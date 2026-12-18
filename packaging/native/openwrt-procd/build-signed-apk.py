#!/usr/bin/env python3
"""Build and verify one offline Happy APK for OpenWrt 25.12 x86-64 or ARM64 generic."""
import argparse
from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
import base64
import sys
import hashlib
import json
import importlib.util
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import tarfile
import tempfile
import time
import zlib

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[2]
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})-r(?:0|[1-9][0-9]{0,5})")
TOOL_PATH = re.compile(r"/[A-Za-z0-9._/-]+")
DESCRIPTION = "Happy native private network management"
APK_INFO_FIELDS = {
    "name", "version", "hashes", "description", "arch", "license", "origin",
    "installed-size", "depends",
}
APK_ARCH = {"linux-amd64": "x86_64", "linux-arm64": "aarch64_generic"}
SPEC = importlib.util.spec_from_file_location("happy_openwrt_stage", ROOT / "stage-openwrt.py")
STAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STAGE)
APK_RUNTIME_DEPENDS = STAGE.RUNTIME_DEPENDS


# Pair production has a reviewed source commit. Standalone and relocated
# readers deliberately have no checkout prerequisite.
_NOTICE_ROOT = "docs/reference/licenses"
_NOTICE_FILES = ("THIRD_PARTY_NOTICES.md", "docs/terminal/xterm-LICENSE.txt")
_NOTICES = ContextVar("openwrt_notices", default=None)


@contextmanager
def source_notices(revision):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Invalid OpenWrt notice revision")
    listing = subprocess.check_output(
        ["git", "--no-optional-locks", "--no-replace-objects", "ls-tree", "-rz",
         revision, "--", *_NOTICE_FILES, _NOTICE_ROOT], cwd=REPO,
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1"}, stderr=subprocess.DEVNULL)
    if not listing.endswith(b"\0"):
        raise ValueError("Missing tracked notices")
    notices = {}
    for entry in listing[:-1].split(b"\0"):
        metadata, name = entry.decode("ascii").split("\t")
        if (not re.fullmatch(r"100644 blob [0-9a-f]{40}", metadata)
                or name in notices or not (name in _NOTICE_FILES or name.startswith(_NOTICE_ROOT + "/"))
                or any(part in (".", "..") or not re.fullmatch(r"[A-Za-z0-9@._+-]+", part)
                       for part in name.split("/"))):
            raise ValueError("Invalid tracked notice")
        path = REPO/name
        info = path.lstat()
        if (path.resolve(strict=True) != path or not stat.S_ISREG(info.st_mode)
                or info.st_mode & 0o111 or info.st_nlink != 1):
            raise ValueError("Invalid notice source")
        data = STAGE.read_input(path, 1 << 20)
        if hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() != metadata[-40:]:
            raise ValueError("Notice differs from approved commit")
        notices[name] = data
    if not all(name in notices for name in (*_NOTICE_FILES, _NOTICE_ROOT + "/runtime/inventory.json")):
        raise ValueError("Incomplete tracked notices")
    # Use the validated bytes for both signing and the producer's own
    # readback. Never enumerate ignored working files on this path.
    token = _NOTICES.set(notices)
    try:
        yield
    finally:
        _NOTICES.reset(token)


def package_rows(payload, target, manifest_format, *, fresh=None):
    rows = STAGE.fresh_install_rows(payload) if fresh is None else fresh
    doc = "usr/share/doc/happy/"
    manifest = STAGE.manifest_bytes({"format": manifest_format}, target, rows)
    rows.append((doc + "manifest.json", 0o644, manifest))
    notices = _NOTICES.get()
    if notices is not None:
        rows.extend((doc + Path(name).name, 0o644, notices[name]) for name in _NOTICE_FILES)
        licenses = {name[len(_NOTICE_ROOT)+1:]: notices[name] for name in sorted(notices, key=Path)
                    if name.startswith(_NOTICE_ROOT + "/")}
    else:
        rows.extend([
            (doc + "THIRD_PARTY_NOTICES.md", 0o644, STAGE.read_input(REPO / "THIRD_PARTY_NOTICES.md", 1 << 20)),
            (doc + "xterm-LICENSE.txt", 0o644, STAGE.read_input(REPO / "docs/terminal/xterm-LICENSE.txt", 1 << 20)),
        ])
        license_root = REPO / "docs/reference/licenses"
        licenses = {}
        if license_root.is_symlink() or not license_root.is_dir():
            raise ValueError("retained license tree is missing or unsafe")
        for license_file in sorted(license_root.rglob("*")):
            if license_file.is_symlink():
                raise ValueError("license source symlinks are not supported")
            if license_file.is_file():
                rel = license_file.relative_to(license_root).as_posix()
                licenses[rel] = STAGE.read_input(license_file, 1 << 20)
    # Validate the exact bytes about to be staged, not a separate disk read.
    # This retained-source check is independent of binary/SBOM qualification.
    try:
        modules = json.loads(licenses["runtime/inventory.json"])["modules"]
        if not isinstance(modules, dict) or not modules:
            raise ValueError("empty runtime inventory")
        for module in modules.values():
            files = module["files"]
            if not isinstance(files, dict) or not files:
                raise ValueError("empty module notice inventory")
            for name, expected in files.items():
                if hashlib.sha256(licenses["runtime/" + name]).hexdigest() != expected:
                    raise ValueError("notice digest mismatch")
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError("retained runtime license inventory does not match staged notices") from error
    rows.extend((doc + "licenses/" + rel, 0o644, content) for rel, content in licenses.items())
    return rows


def add_build_source(parser):
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--binary", type=Path, action=STAGE.SingleInput)
    source.add_argument("--archive", type=Path, action=STAGE.SingleInput,
                        help="Canonical absolute path of a reviewed fresh procd archive (not an upgrade)")
    parser.add_argument("--archive-sha256", action=STAGE.SingleInput,
                        help="Independent approval of the complete fresh archive, in addition to --sha256")


class FreshArchive:
    def __init__(self, path, pin):
        self.path = path
        self.pin = pin


def build_source(parser, args):
    if (args.archive is None) != (args.archive_sha256 is None):
        parser.error("provide --archive and --archive-sha256 together instead of --binary")
    if args.archive is None:
        return args.binary
    if not STAGE.SHA256.fullmatch(args.archive_sha256) or args.archive_sha256 == args.sha256:
        parser.error("provide separate approved digests for the archive and ELF")
    return FreshArchive(args.archive, args.archive_sha256)


def approved_rows(binary, approved, target, manifest_format):
    if not isinstance(binary, FreshArchive):
        return package_rows(approved_payload(binary, approved, target), target, manifest_format)
    # Keep the verified ELF and exact factory files together; don't extract
    # arbitrary members or read the factory files again to package them.
    path = binary.path
    if path.resolve(strict=True) != path:
        raise ValueError("expected a canonical absolute staging path")
    spec = importlib.util.spec_from_file_location("happy_stage_input", ROOT / "prepare-package-input.py")
    consumer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(consumer)
    observed = []
    packed = STAGE.read_input(path, STAGE.MAX_ARCHIVE, observed=observed)
    if hashlib.sha256(packed).hexdigest() != binary.pin:
        raise ValueError("archive differs from approval")
    try:
        rows = consumer.binary_from_stage(packed, target, approved, return_rows=True)
    except (zlib.error, tarfile.TarError) as exc:
        raise ValueError("invalid staging archive") from exc
    if path.resolve(strict=True) != path or STAGE.input_stamp(path.lstat()) != observed[0][1]:
        raise ValueError("staging archive changed")
    return package_rows(None, target, manifest_format, fresh=rows)


def approved_payload(binary, approved, target):
    if target not in APK_ARCH:
        raise ValueError("unsupported OpenWrt APK target")
    if not STAGE.SHA256.fullmatch(approved):
        raise ValueError("invalid independently approved binary digest")
    payload = STAGE.read_input(binary, STAGE.MAX_BINARY)
    if hashlib.sha256(payload).hexdigest() != approved:
        raise ValueError("binary SHA-256 does not match")
    STAGE.check_elf(payload, target)
    return payload


def stage_payload(binary, approved, root, target="linux-amd64"):
    rows = approved_rows(binary, approved, target, "happy-openwrt-25.12-apk-payload-v1")
    config = next(data for name, _, data in rows if name == "etc/config/happy")
    doc = "usr/share/doc/happy/"
    key = "lib/apk/packages/happy."
    rows.extend([
        (key + "conffiles", 0o644, b"/etc/config/happy\n"),
        (key + "conffiles_static", 0o644, ("/etc/config/happy " + hashlib.sha256(config).hexdigest() + "\n").encode()),
    ])
    rows.append((key + "list", 0o644, "".join("/" + name + "\n" for name, _, _ in sorted(rows)).encode()))
    root.mkdir(mode=0o755)
    for name, mode, content in rows:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as out:
            out.write(content)
        path.chmod(mode)
    for directory in [root, *[path for path in root.rglob("*") if path.is_dir()]]:
        directory.chmod(0o755)
    # These expectations come from exact staged bytes, not from the APK tool.
    staged_sizes = tuple((name, len(content)) for name, _, content in rows)
    staged_notices = {name: (mode, len(content), hashlib.sha256(content).hexdigest())
                      for name, mode, content in rows if name.startswith(doc)}
    return staged_sizes, staged_notices


def read_signing_key(path):
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("signing key path must be absolute and canonical")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as key:
        info = os.fstat(key.fileno())
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_uid != os.geteuid() or info.st_nlink != 1 or not 0 < info.st_size <= 65536):
            raise ValueError("signing key must be an owned, private 0600 regular file")
        result = key.read(65537)
        after = os.fstat(key.fileno())
        if len(result) != info.st_size or after.st_mtime_ns != info.st_mtime_ns or after.st_ctime_ns != info.st_ctime_ns:
            raise ValueError("signing key changed during read")
    return result


MAX_ADBDUMP = 128 * 1024
MAX_APK = 80 << 20
PATH_SEGMENT = re.compile(r"[a-zA-Z0-9_@.+~-]{1,255}")


def bounded_adbdump(argv, env, fd, *, timeout=25, limit=MAX_ADBDUMP):
    """Read actual tool output without relying on an after-the-fact size check."""
    deadline = time.monotonic() + timeout
    data = bytearray()
    completed = False
    with subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, start_new_session=True, pass_fds=(fd,)) as child:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or not selector.select(remaining):
                        raise subprocess.TimeoutExpired(argv, timeout)
                    block = os.read(child.stdout.fileno(), min(8192, limit + 1 - len(data)))
                    if not block:
                        break
                    data.extend(block)
                    if len(data) > limit:
                        raise ValueError("stock APK metadata exceeds the readback bound")
            if child.wait(timeout=max(0, deadline - time.monotonic())):
                raise subprocess.CalledProcessError(child.returncode, argv)
            completed = True
        finally:
            if not completed:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait(timeout=3)
    return bytes(data)


def stock_json(raw, limit):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate stock APK metadata key")
            result[key] = value
        return result

    if not 0 < len(raw) <= limit:
        raise ValueError("invalid stock APK metadata size")
    def reject_constant(_):
        raise ValueError("non-JSON value in stock APK metadata")

    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_constant)
    except (ValueError, RecursionError) as error:
        raise ValueError("invalid stock APK metadata") from error


def verify_current_metadata(raw, version, target, expected_members, staged_sizes):
    def segment(name):
        return isinstance(name, str) and name not in (".", "..") and PATH_SEGMENT.fullmatch(name)

    parsed = stock_json(raw, MAX_ADBDUMP)
    if not isinstance(parsed, dict) or set(parsed) != {"info", "paths"}:
        raise ValueError("unexpected stock APK envelope")
    info = parsed["info"]
    # Unexpected package-info keys can change how apk selects or installs a
    # package without changing the file roster. Require the exact mkpkg profile.
    if (not isinstance(info, dict) or set(info) != APK_INFO_FIELDS
            or (info["name"], info["version"], info["arch"], info["origin"],
                info["license"], info["description"]) != (
                    "happy", version, APK_ARCH[target], "happy", "LicenseRef-Happy", DESCRIPTION)
            or not isinstance(info["hashes"], str)
            or not re.fullmatch(r"[0-9a-f]{40}", info["hashes"])):
        raise ValueError("stock APK package identity does not match current profile")
    # Stock mkpkg sums the regular member lengths. The upgrade space check
    # relies on this signed field, so do not publish a divergent estimate.
    installed_size = info.get("installed-size")
    if (type(installed_size) is not int or not 0 < installed_size <= MAX_APK
            or installed_size != sum(size for _, size in staged_sizes)):
        raise ValueError("stock APK installed size does not match the staged payload")
    deps = info.get("depends")
    if (not isinstance(deps, list) or not all(isinstance(item, str) for item in deps)
            or sorted(deps) != sorted(APK_RUNTIME_DEPENDS)):
        raise ValueError("stock APK dependencies do not match current profile")
    paths = parsed["paths"]
    if not isinstance(paths, list) or not 1 <= len(paths) <= 256:
        raise ValueError("invalid stock APK path roster")
    dirs, files = set(), {}
    for entry in paths:
        if (not isinstance(entry, dict) or not set(entry) <= {"name", "acl", "files"}
                or entry.get("acl") != {"user": "root", "group": "root", "mode": 0o755}):
            raise ValueError("invalid stock APK directory metadata")
        name = entry.get("name")
        if "name" not in entry:  # A single stock root entry is unnamed.
            name = ""
        elif not isinstance(name, str) or not all(segment(part) for part in name.split("/")):
            raise ValueError("non-canonical stock APK directory")
        if name in dirs or name in files:
            raise ValueError("duplicate or aliased stock APK path")
        dirs.add(name)
        entries = entry.get("files", [])
        if not isinstance(entries, list) or len(entries) > 256:
            raise ValueError("invalid stock APK directory members")
        for file in entries:
            if (not isinstance(file, dict) or set(file) != {"name", "acl", "size", "mtime", "hash"}
                    or not segment(file["name"])):
                raise ValueError("non-regular or aliased stock APK member")
            path = name + "/" + file["name"] if name else file["name"]
            if path in files or path in dirs:
                raise ValueError("duplicate or aliased stock APK member")
            files[path] = file
    # stage_payload writes no empty directories. Any extra dir or file can
    # change the install footprint even when the pinned runtime files match.
    staged_dirs = {""}
    staged_paths = dict(staged_sizes)
    for name in staged_paths:
        parent = name.rpartition("/")[0]
        while parent:
            staged_dirs.add(parent)
            parent = parent.rpartition("/")[0]
    if files.keys() != staged_paths.keys() or dirs != staged_dirs:
        raise ValueError("stock APK path roster does not match the staged payload")
    if any(type(files[name]["size"]) is not int or files[name]["size"] != size
           for name, size in staged_sizes):
        raise ValueError("stock APK member size does not match the staged payload")
    for name, (mode, size, digest) in expected_members.items():
        file = files.get(name)
        if not file or (file["acl"], file["size"], file["hash"]) != (
                {"user": "root", "group": "root", "mode": mode}, size, digest):
            raise ValueError("stock APK required current-profile member mismatch")
    return info["hashes"]


def inode_pin(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def bounded_fd_sha256(stream, size):
    if not 0 < size < MAX_APK:
        raise ValueError("invalid signed APK input size")
    stream.seek(0)
    remaining = size
    digest = hashlib.sha256()
    while remaining:
        data = stream.read(min(remaining, 1 << 20))
        if not data:
            raise ValueError("APK input shortened during bounded read")
        digest.update(data)
        remaining -= len(data)
    if stream.read(1):
        raise ValueError("APK input grew during bounded read")
    return digest.hexdigest()


def current_profile(root, approved):
    """Only boot/config custody files, pinned from the staged tree before signing."""
    profile = {}
    for name, mode, limit in (
            ("usr/sbin/happy", 0o755, STAGE.MAX_BINARY),
            ("etc/init.d/happy", 0o755, STAGE.MAX_INIT),
            ("etc/config/happy", 0o644, 4096),
            (STAGE.UCI_HELPER, 0o644, STAGE.MAX_UCI_HELPER),
            ("lib/apk/packages/happy.conffiles", 0o644, 4096),
            ("lib/apk/packages/happy.conffiles_static", 0o644, 4096),
            ("lib/apk/packages/happy.list", 0o644, MAX_ADBDUMP)):
        path = root / name
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb", buffering=0) as stream:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or stat.S_IMODE(before.st_mode) != mode or not 0 < before.st_size <= limit):
                raise ValueError("unexpected staged current-profile member")
            digest = bounded_fd_sha256(stream, before.st_size)
            if (inode_pin(os.fstat(fd)) != inode_pin(before)
                    or (name == "usr/sbin/happy" and digest != approved)):
                raise ValueError("staged current-profile member changed")
            profile[name] = (mode, before.st_size, digest)
    return profile


def verify_signed_fd(package, signed, apk, tool_pin, keys, env, version, target,
                     expected_members, staged_sizes, *, approved_digest):
    fd = package.fileno()
    size = os.fstat(fd)
    if (not stat.S_ISREG(size.st_mode) or size.st_uid != os.geteuid()
            or size.st_nlink != 1 or not 0 < size.st_size < MAX_APK):
        raise ValueError("unexpected signed APK shape")
    if approved_digest is None:  # Builder-owned scratch file, never the retained input.
        os.fchmod(fd, 0o600)
    started = os.fstat(fd)
    if started.st_size != size.st_size:
        raise ValueError("signed APK size changed before verification")
    pin = inode_pin(started)
    digest = bounded_fd_sha256(package, size.st_size)
    if approved_digest is not None and digest != approved_digest:
        raise ValueError("retained APK digest mismatch")
    if inode_pin(os.fstat(fd)) != pin:
        raise ValueError("signed APK changed before verification")
    on_fd = f"/proc/self/fd/{fd}"
    apk_offline = [str(apk), "--no-network", "--no-cache", "--no-logfile",
                   "--repositories-file", "/dev/null", "--keys-dir", str(keys)]
    subprocess.run([*apk_offline, "verify", on_fd], env=env, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True,
                   timeout=60, pass_fds=(fd,))
    if inode_pin(os.fstat(fd)) != pin or inode_pin(apk.lstat()) != tool_pin:
        raise ValueError("signed APK or verified APK tool changed during verification")
    metadata = bounded_adbdump([*apk_offline, "adbdump", "--format", "json", on_fd], env, fd)
    hashes = verify_current_metadata(metadata, version, target, expected_members, staged_sizes)
    if (bounded_fd_sha256(package, size.st_size) != digest
            or inode_pin(os.fstat(fd)) != pin or inode_pin(signed.lstat()) != pin
            or inode_pin(apk.lstat()) != tool_pin):
        raise ValueError("signed APK changed during metadata readback")
    return digest, hashes


def packaging_tools(host):
    if not TOOL_PATH.fullmatch(str(host)) or host.resolve(strict=True) != host:
        raise ValueError("use the canonical staging_dir/host of a verified OpenWrt 25.12 ImageBuilder")
    apk, fakeroot, faked = (host / "bin" / name for name in ("apk", "fakeroot", "faked"))
    fakeroot_library = host / "lib/libfakeroot.so"
    if not all(path.is_file() and os.access(path, os.X_OK) for path in (apk, fakeroot, faked)) or not fakeroot_library.is_file():
        raise ValueError("verified OpenWrt host packaging tools are incomplete")
    if apk.resolve(strict=True) != apk or not stat.S_ISREG(apk.lstat().st_mode):
        raise ValueError("verified ImageBuilder APK program is not canonical")
    return apk, fakeroot, faked, fakeroot_library


def build(binary, approved, version, host, key, public_key, output, target="linux-amd64"):
    if target not in APK_ARCH:
        raise ValueError("unsupported OpenWrt APK target")
    if not VERSION.fullmatch(version):
        raise ValueError("version must be X.Y.Z-rN")
    apk, fakeroot, faked, fakeroot_library = packaging_tools(host)
    tool_pin = inode_pin(apk.lstat())
    parent = output.parent
    if not output.is_absolute() or output.suffix != ".apk" or parent.resolve(strict=True) != parent:
        raise ValueError("output must be a canonical absolute .apk path")
    info = parent.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("output directory must be owned with mode 0700")
    if os.path.lexists(output):
        raise FileExistsError("refuse to replace an existing APK")
    with tempfile.TemporaryDirectory(prefix=".happy-openwrt-apk-", dir=parent) as work:
        scratch = Path(work)
        root = scratch / "root"
        staged_sizes, staged_notices = stage_payload(binary, approved, root, target)
        expected_members = current_profile(root, approved)
        expected_members.update(staged_notices)
        signed = scratch / "package.apk"
        key_file = scratch / "signing.pem"
        key_file.touch(mode=0o600, exist_ok=False)
        key_file.write_bytes(read_signing_key(key))
        keys = scratch / "keys"
        keys.mkdir(mode=0o700)
        (keys / "operator.pem").write_bytes(STAGE.read_input(public_key, 1 << 16))
        env = {"PATH": str(host / "bin") + ":/usr/bin:/bin", "STAGING_DIR_HOST": str(host),
               "HOME": str(scratch), "LANG": "C", "TZ": "UTC", "SOURCE_DATE_EPOCH": "0"}
        form = [str(fakeroot), "-l", str(fakeroot_library), "-f", str(faked), "--", str(apk), "mkpkg",
                "--sign-key", str(key_file), "--info", "name:happy", "--info", "version:" + version,
                "--info", "arch:" + APK_ARCH[target], "--info", "description:" + DESCRIPTION,
                "--info", "license:LicenseRef-Happy", "--info", "origin:happy", "--info", "depends:" + " ".join(APK_RUNTIME_DEPENDS),
                "--files", str(root), "--output", str(signed)]
        subprocess.run(form, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True, timeout=120)
        key_file.unlink()
        fd = os.open(signed, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb", buffering=0) as package:
            digest, _ = verify_signed_fd(package, signed, apk, tool_pin, keys, env, version, target,
                                         expected_members, staged_sizes, approved_digest=None)
            os.fsync(fd)
            os.link(signed, output, follow_symlinks=False)
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return digest


def verify_local_apk(args, *, scratch_dir=None):
    """Read a retained local-file install, never infer the identity of a repository selection."""
    signed, host = args.apk, args.imagebuilder_host
    if (not VERSION.fullmatch(args.version) or signed.suffix != ".apk"
            or not signed.is_absolute() or signed.resolve(strict=True) != signed
            or not STAGE.SHA256.fullmatch(args.apk_sha256)
            or not STAGE.SHA256.fullmatch(args.public_key_sha256)):
        raise ValueError("canonical local APK, version and independent SHA-256 values required")
    apk = host / "bin/apk"
    if (not TOOL_PATH.fullmatch(str(host)) or apk.resolve(strict=True) != apk
            or not stat.S_ISREG(apk.lstat().st_mode) or not os.access(apk, os.X_OK)):
        raise ValueError("use a verified ImageBuilder host APK tool")
    tool_pin = inode_pin(apk.lstat())
    public = STAGE.read_input(args.public_key, 1 << 16)
    if hashlib.sha256(public).hexdigest() != args.public_key_sha256:
        raise ValueError("operator public key mismatch")
    with tempfile.TemporaryDirectory(prefix="happy-openwrt-local-", dir=scratch_dir) as work:
        scratch = Path(work)
        root = scratch / "root"
        sizes, notices = stage_payload(args.binary, args.sha256, root, args.target)
        expected = current_profile(root, args.sha256)
        expected.update(notices)
        keys = scratch / "keys"
        keys.mkdir(mode=0o700)
        (keys / "operator.pem").write_bytes(public)
        env = {"PATH": str(host / "bin") + ":/usr/bin:/bin", "STAGING_DIR_HOST": str(host),
               "HOME": work, "LANG": "C", "TZ": "UTC", "SOURCE_DATE_EPOCH": "0"}
        fd = os.open(signed, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb", buffering=0) as package:
            digest, hashes = verify_signed_fd(package, signed, apk, tool_pin, keys, env, args.version,
                                              args.target, expected, sizes, approved_digest=args.apk_sha256)
    return {"version": args.version, "target": args.target, "packageSha256": digest,
            "operatorPublicKeySha256": args.public_key_sha256, "binarySha256": args.sha256,
            "initSha256": expected["etc/init.d/happy"][2],
            "localFileQ1": "Q1" + base64.b64encode(bytes.fromhex(hashes)).decode("ascii")}


def retain_local_apk(args):
    """Keep a reviewed local-file APK and its exact native ELF together. No signing or installation."""
    return _retain_apk(args, repository=False)


def retain_repository_apk(args):
    """Keep the original signed repository index, signed APK and exact ELF together. No keys copied."""
    return _retain_apk(args, repository=True)


def _retain_apk(args, *, repository):
    import ctypes

    output = args.output
    parent = output.parent
    if (sys.platform != "linux" or not output.is_absolute() or output.name in ("", ".", "..")
            or parent.resolve(strict=True) != parent or os.path.lexists(output)
            or output.is_relative_to(args.imagebuilder_host) or output.is_relative_to(REPO)):
        raise ValueError("expected a new private Linux retention directory")
    info = parent.stat()
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700 or not stat.S_ISDIR(info.st_mode):
        raise ValueError("private output parent required")
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if rename is None:
        raise ValueError("atomic no-replace rename unavailable")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    pins = {}
    verify = verify_repository_apk if repository else verify_local_apk
    inputs = [args.apk, args.binary, args.public_key, args.imagebuilder_host/"bin/apk"]
    copies = [("happy.apk", args.apk, MAX_APK-1, args.apk_sha256),
              ("happy", args.binary, STAGE.MAX_BINARY, args.sha256)]
    if repository:
        inputs.extend((args.index, args.index_public_key))
        copies.append(("packages.adb", args.index, 8 << 20, args.index_sha256))
    for source in inputs:
        if not source.is_absolute() or source.resolve(strict=True) != source:
            raise ValueError("canonical retention inputs required")
        st = source.lstat()
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("regular retention inputs required")
        pins[source] = inode_pin(st)
    receipt = verify(args)
    with tempfile.TemporaryDirectory(prefix=".happy-retain-", dir=parent) as tmp:
        pair = Path(tmp)/"pair"
        pair.mkdir(mode=0o700)
        for name, source, limit, expected in copies:
            data = STAGE.read_input(source, limit)
            if hashlib.sha256(data).hexdigest() != expected:
                raise ValueError("retention bytes changed")
            path = pair/name
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(fd)
                st = os.fstat(fd)
                if st.st_nlink != 1 or stat.S_IMODE(st.st_mode) != 0o600:
                    raise ValueError("unexpected retained file")
                pins[path] = inode_pin(st)
            del data
        if stat.S_IMODE(pair.lstat().st_mode) != 0o700 or set(os.listdir(pair)) != {row[0] for row in copies}:
            raise ValueError("unexpected retention layout")
        pins[pair] = inode_pin(pair.lstat())
        copied = argparse.Namespace(**vars(args))
        copied.apk, copied.binary = pair/"happy.apk", pair/"happy"
        if repository:
            copied.index = pair/"packages.adb"
        if verify(copied) != receipt:
            raise ValueError("retained local APK readback differs")
        directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open(pair, directory)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        fd = os.open(parent, directory)
        try:
            held = os.fstat(fd)
            if (not os.path.samestat(info, held) or held.st_uid != os.geteuid()
                    or stat.S_IMODE(held.st_mode) != 0o700
                    or any(p.resolve(strict=True) != p or inode_pin(p.lstat()) != pin for p, pin in pins.items())):
                raise ValueError("retention input or staged copy changed")
            if rename(fd, os.fsencode(pair.relative_to(parent)), fd, os.fsencode(output.name), 1):
                raise OSError(ctypes.get_errno(), "cannot publish retained local APK")
            os.fsync(fd)
        finally:
            os.close(fd)
    return receipt


def repository_row(raw, args, *, regenerated=False):
    index = stock_json(raw, 8 << 20)
    if (not isinstance(index, dict) or not set(index) <= {"description", "pkgname-spec", "packages"}
            or not isinstance(index.get("packages"), list)
            or not all(isinstance(index[k], str) for k in index if k != "packages")):
        raise ValueError("expected a stock ADB index")
    rows = index["packages"]
    if (regenerated and len(rows) != 1) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("invalid repository package set")
    matches = [row for row in rows if (row.get("name"), row.get("version"), row.get("arch")) ==
               ("happy", args.version, APK_ARCH[args.target])]
    if (len(matches) != 1 or not isinstance(matches[0].get("hashes"), str)
            or not STAGE.SHA256.fullmatch(matches[0]["hashes"])
            or type(matches[0].get("file-size")) is not int
            or matches[0]["file-size"] != args.apk.stat().st_size):
        raise ValueError("expected exactly one matching SHA-256 package identity")
    return matches[0]


def verify_repository_apk(args, *, exact_spec=None, scratch_dir=None):
    """Bind a retained signed repository index to a separately verified APK, offline."""
    tool = args.imagebuilder_host / "bin/apk"
    inputs = (tool, args.apk, args.binary, args.public_key, args.index, args.index_public_key)
    if any(not path.is_absolute() or path.resolve(strict=True) != path for path in inputs):
        raise ValueError("expected canonical retained paths")
    pins = {path: inode_pin(path.lstat()) for path in inputs}

    def stable():
        if any(path.resolve(strict=True) != path or inode_pin(path.lstat()) != pin
               for path, pin in pins.items()):
            raise ValueError("retained inputs changed")

    public = STAGE.read_input(args.index_public_key, 65536)
    if hashlib.sha256(public).hexdigest() != args.index_public_key_sha256:
        raise ValueError("index key differs")
    # This performs the complete package signature and payload check. Its
    # local-file identity is never a substitute for the repository identity.
    receipt = verify_local_apk(args) if scratch_dir is None else verify_local_apk(args, scratch_dir=scratch_dir)
    del receipt["localFileQ1"]
    stable()
    with tempfile.TemporaryDirectory(prefix="happy-openwrt-index-", dir=scratch_dir) as work:
        scratch = Path(work)
        env = {"PATH": str(tool.parent) + ":/usr/bin:/bin", "STAGING_DIR_HOST": str(args.imagebuilder_host),
               "HOME": work, "LANG": "C", "TZ": "UTC", "SOURCE_DATE_EPOCH": "0"}

        def offline(name, key):
            keys = scratch / name
            keys.mkdir(mode=0o700)
            (keys / "operator.pem").write_bytes(key)
            return [str(tool), "--no-network", "--no-cache", "--no-logfile",
                    "--repositories-file", "/dev/null", "--keys-dir", str(keys)]

        def run(base, fd, *command):
            stable()
            subprocess.run([*base, *command, f"/proc/self/fd/{fd}"], env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True,
                           timeout=60, pass_fds=(fd,))
            stable()

        def dump(base, fd):
            return bounded_adbdump([*base, "adbdump", "--format", "json", f"/proc/self/fd/{fd}"],
                                   env, fd, limit=8 << 20)

        index_cmd = offline("repository", public)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(args.index, flags), "rb", buffering=0) as stream:
            fd = stream.fileno()
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                    or info.st_size > 8 << 20 or inode_pin(info) != pins[args.index]
                    or bounded_fd_sha256(stream, info.st_size) != args.index_sha256):
                raise ValueError("retained index differs")
            # adbdump alone accepts untrusted input. Always verify separately.
            run(index_cmd, fd, "verify")
            raw = dump(index_cmd, fd)
            original = repository_row(raw, args, regenerated=exact_spec is not None)
            if exact_spec is not None and stock_json(raw, 8 << 20).get("pkgname-spec") != exact_spec:
                raise ValueError("index filename format differs")
            if bounded_fd_sha256(stream, info.st_size) != args.index_sha256:
                raise ValueError("index changed")

        # apk-tools 3.0.5 mkndx generates identity from ADB metadata, not
        # the APK file digest. Never use --index, a signing key or a network.
        key = STAGE.read_input(args.public_key, 65536)
        if hashlib.sha256(key).hexdigest() != args.public_key_sha256:
            raise ValueError("package key differs")
        package_cmd = offline("package", key)
        comparison = scratch / "comparison.adb"
        with os.fdopen(os.open(args.apk, flags), "rb", buffering=0) as package:
            if inode_pin(os.fstat(package.fileno())) != pins[args.apk]:
                raise ValueError("package changed")
            run(package_cmd, package.fileno(), "mkndx", "--hash", "sha256", "--output", str(comparison))
        with os.fdopen(os.open(comparison, flags), "rb") as generated:
            expected = repository_row(dump(package_cmd, generated.fileno()), args, regenerated=True)
        if json.dumps(original, sort_keys=True) != json.dumps(expected, sort_keys=True):
            raise ValueError("approved repository row does not match signed APK")
        stable()
    q1 = "Q1" + base64.b64encode(bytes.fromhex(original["hashes"])[:20]).decode("ascii")
    return dict(receipt, repositoryQ1=q1, repositoryIdentity=original["hashes"],
                indexSha256=args.index_sha256, indexPublicKeySha256=args.index_public_key_sha256)


def verify_retained_apk(args, *, repository):
    """Verify one published retention directory without re-running retention."""
    root = args.retained_directory
    parent = root.parent
    if (sys.platform != "linux" or root == parent or not root.is_absolute()
            or root.resolve(strict=True) != root or root.is_relative_to(args.imagebuilder_host)
            or root.is_relative_to(REPO)):
        raise ValueError("expected a canonical private APK retention directory")
    leaves = {"happy.apk", "happy"} | ({"packages.adb"} if repository else set())
    directory = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    regular = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
    uid = os.geteuid()

    def mounted_pin(fd):
        value = inode_pin(os.fstat(fd))
        rows = [row.split()[1:] for row in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
                if row.startswith("mnt_id:")]
        if len(rows) != 1 or len(rows[0]) != 1 or not rows[0][0].isascii() or not rows[0][0].isdigit():
            raise ValueError("cannot identify retention mount")
        return rows[0][0], value

    with ExitStack() as stack:
        def opened(path, flags, *, dir_fd=None):
            fd = os.open(path, flags, dir_fd=dir_fd)
            stack.callback(os.close, fd)
            return fd

        anchor = opened(parent, directory)
        held = opened(root.name, directory, dir_fd=anchor)
        parent_pin, root_pin = mounted_pin(anchor), mounted_pin(held)
        if (any(os.fstat(fd).st_uid != uid or stat.S_IMODE(os.fstat(fd).st_mode) != 0o700
                for fd in (anchor, held)) or root_pin[0] != parent_pin[0] or set(os.listdir(held)) != leaves):
            raise ValueError("unexpected private APK retention directory")
        originals = {}
        for name in sorted(leaves):
            fd = opened(name, regular, dir_fd=held)
            st = os.fstat(fd)
            pin = mounted_pin(fd)
            if (not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600
                    or st.st_uid != uid or st.st_nlink != 1 or pin[0] != root_pin[0]):
                raise ValueError("unexpected retained APK member")
            originals[name] = fd, pin

        # Existing official signature, manifest, digest, and source-specific Q1
        # verifiers; trust still comes from the independent original approvals.
        inputs = argparse.Namespace(**vars(args))
        inputs.apk, inputs.binary = root/"happy.apk", root/"happy"
        if repository:
            inputs.index = root/"packages.adb"
        # Do not honor TMPDIR inside the retained tree or its private parent.
        scratch = Path("/tmp").resolve(strict=True)
        if scratch.is_relative_to(parent):
            raise ValueError("verification scratch must be outside the retained directory")
        proof = (verify_repository_apk if repository else verify_local_apk)(inputs, scratch_dir=scratch)

        # Reopen fixed names from the original directory and compare held
        # objects and mount IDs before accepting even identical replacement bytes.
        def recheck(path, fd, pin, flags, *, dir_fd=None):
            current = opened(path, flags, dir_fd=dir_fd)
            if mounted_pin(fd) != pin or mounted_pin(current) != pin:
                raise ValueError("retained APK directory or member changed")

        recheck(parent, anchor, parent_pin, directory)
        recheck(root.name, held, root_pin, directory, dir_fd=anchor)
        for name, (fd, pin) in originals.items():
            recheck(name, fd, pin, regular, dir_fd=held)
        if (root.resolve(strict=True) != root or set(os.listdir(held)) != leaves
                or mounted_pin(held) != root_pin):
            raise ValueError("retained APK directory changed")
    return dict(proof, retainedDirectoryVerified=True, originalInvocationVerified=False)


def verify_local_main(argv, *, retain=False, repository=False, published=False):
    operation = retain_local_apk if retain else verify_local_apk
    if repository:
        operation = retain_repository_apk if retain else verify_repository_apk
    parser = argparse.ArgumentParser(
        description=verify_retained_apk.__doc__ if published else operation.__doc__, allow_abbrev=False)
    if repository:
        for option in ("index", "index-public-key"):
            if not (published and option == "index"):
                parser.add_argument("--" + option, type=Path, required=True, action="append")
            parser.add_argument("--" + option + "-sha256", required=True, action="append")
    if retain:
        parser.add_argument("--output", type=Path, required=True, action="append")
    paths = ("retained-directory",) if published else ("apk", "binary")
    for name in (*paths, "imagebuilder-host", "public-key"):
        parser.add_argument("--" + name, type=Path, required=True, action="append")
    for name in ("apk-sha256", "sha256", "public-key-sha256", "version"):
        parser.add_argument("--" + name, required=True, action="append")
    parser.add_argument("--target", choices=tuple(APK_ARCH), required=True, action="append")
    args = parser.parse_args(argv)
    for name, values in vars(args).items():
        if len(values) != 1:
            parser.error("supply each path and approval exactly once")
        setattr(args, name, values[0])
    try:
        receipt = verify_retained_apk(args, repository=repository) if published else operation(args)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        if published:
            parser.exit(1, "Retained OpenWrt APK directory not verified. Preserve it; do not rerun retention.\n")
        if repository and retain:
            parser.exit(1, "Repository APK retention refused or unconfirmed; inspect the destination separately.\n")
        if repository:
            parser.exit(1, "Retained OpenWrt repository identity unconfirmed.\n")
        if retain:
            parser.exit(1, "Local APK retention refused or unconfirmed; inspect the destination separately.\n")
        parser.exit(1, f"Retained OpenWrt local APK refused ({type(error).__name__}).\n")
    print(json.dumps(receipt, sort_keys=True))


def main():
    if sys.argv[1:2] == ["--verify-retained-local-apk"]:
        return verify_local_main(sys.argv[2:], published=True)
    if sys.argv[1:2] == ["--verify-retained-repository-apk"]:
        return verify_local_main(sys.argv[2:], repository=True, published=True)
    if sys.argv[1:2] == ["--retain-repository-apk"]:
        return verify_local_main(sys.argv[2:], retain=True, repository=True)
    if sys.argv[1:2] == ["--verify-repository-apk"]:
        return verify_local_main(sys.argv[2:], repository=True)
    if sys.argv[1:2] == ["--retain-local-apk"]:
        return verify_local_main(sys.argv[2:], retain=True)
    if sys.argv[1:2] == ["--verify-local-apk"]:
        return verify_local_main(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    add_build_source(parser)
    for name in ("imagebuilder-host", "signing-key", "public-key", "output"):
        parser.add_argument("--" + name, required=True, action=STAGE.SingleInput, type=Path)
    parser.add_argument("--sha256", required=True, action=STAGE.SingleInput)
    parser.add_argument("--version", required=True, action=STAGE.SingleInput)
    parser.add_argument("--target", choices=tuple(APK_ARCH), action=STAGE.SingleInput,
                        help="OpenWrt package target (default linux-amd64)")
    args = parser.parse_args()
    try:
        digest = build(build_source(parser, args), args.sha256, args.version, args.imagebuilder_host,
                       args.signing_key, args.public_key, args.output, args.target or "linux-amd64")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"OpenWrt APK build refused or unconfirmed ({type(error).__name__}); verify destination before retrying.\n")
    print(f"verified_signed_apk_sha256 {digest}")


if __name__ == "__main__":
    main()
