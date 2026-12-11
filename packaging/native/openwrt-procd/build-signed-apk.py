#!/usr/bin/env python3
"""Build and verify one offline Happy APK for OpenWrt 25.12 x86-64 or ARM64 generic."""
import argparse
import hashlib
import json
import importlib.util
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[2]
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})\.(?:0|[1-9][0-9]{0,5})-r(?:0|[1-9][0-9]{0,5})")
TOOL_PATH = re.compile(r"/[A-Za-z0-9._/-]+")
APK_ARCH = {"linux-amd64": "x86_64", "linux-arm64": "aarch64_generic"}
SPEC = importlib.util.spec_from_file_location("happy_openwrt_stage", ROOT / "stage-openwrt.py")
STAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STAGE)


def stage_payload(binary, approved, root, target="linux-amd64"):
    if target not in APK_ARCH:
        raise ValueError("unsupported OpenWrt APK target")
    if not STAGE.SHA256.fullmatch(approved):
        raise ValueError("invalid independently approved binary digest")
    payload = STAGE.read_input(binary, STAGE.MAX_BINARY)
    if hashlib.sha256(payload).hexdigest() != approved:
        raise ValueError("binary SHA-256 does not match")
    STAGE.check_elf(payload, target)
    config = STAGE.disabled_factory_uci(STAGE.read_input(ROOT / "files/happy.config", 4096))
    init = STAGE.read_input(ROOT / "files/happy.init", STAGE.MAX_INIT)
    rows = [
        ("etc/config/happy", 0o644, config),
        ("etc/init.d/happy", 0o755, init),
        ("usr/sbin/happy", 0o755, payload),
        (STAGE.UCI_HELPER, 0o644, STAGE.split_reader()),
    ]
    doc = "usr/share/doc/happy/"
    manifest = STAGE.manifest_bytes({"format": "happy-openwrt-25.12-apk-payload-v1"}, target, rows)
    rows.extend([
        (doc + "manifest.json", 0o644, manifest),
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


def build(binary, approved, version, host, key, public_key, output, target="linux-amd64"):
    if target not in APK_ARCH:
        raise ValueError("unsupported OpenWrt APK target")
    if not VERSION.fullmatch(version):
        raise ValueError("version must be X.Y.Z-rN")
    if not TOOL_PATH.fullmatch(str(host)) or host.resolve(strict=True) != host:
        raise ValueError("use the canonical staging_dir/host of a verified OpenWrt 25.12 ImageBuilder")
    apk, fakeroot, faked = (host / "bin" / name for name in ("apk", "fakeroot", "faked"))
    fakeroot_library = host / "lib/libfakeroot.so"
    if not all(path.is_file() and os.access(path, os.X_OK) for path in (apk, fakeroot, faked)) or not fakeroot_library.is_file():
        raise ValueError("verified OpenWrt host packaging tools are incomplete")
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
        stage_payload(binary, approved, root, target)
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
                "--info", "arch:" + APK_ARCH[target], "--info", "description:Happy native private network management",
                "--info", "license:LicenseRef-Happy", "--info", "origin:happy", "--info", "depends:" + " ".join(STAGE.RUNTIME_DEPENDS),
                "--files", str(root), "--output", str(signed)]
        subprocess.run(form, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True, timeout=120)
        subprocess.run([str(apk), "--keys-dir", str(keys), "verify", str(signed)], env=env,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=True, timeout=60)
        key_file.unlink()
        size = signed.stat()
        if not stat.S_ISREG(size.st_mode) or not 0 < size.st_size < 80 << 20:
            raise ValueError("unexpected signed APK shape")
        signed.chmod(0o600)
        with signed.open("rb") as package:
            digest = hashlib.file_digest(package, "sha256").hexdigest()
            os.fsync(package.fileno())
        os.link(signed, output)
        fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return digest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "imagebuilder-host", "signing-key", "public-key", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--target", choices=tuple(APK_ARCH), default="linux-amd64")
    args = parser.parse_args()
    try:
        digest = build(args.binary, args.sha256, args.version, args.imagebuilder_host,
                       args.signing_key, args.public_key, args.output, args.target)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"OpenWrt APK build refused or unconfirmed ({type(error).__name__}); verify destination before retrying.\n")
    print(f"verified_signed_apk_sha256 {digest}")


if __name__ == "__main__":
    main()
