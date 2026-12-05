#!/usr/bin/env python3
"""Build one offline, signed OpenWrt 24.10 x86-64 opkg feed. Never installs."""
import argparse
import gzip
import hashlib
import importlib.util
import io
import json
import os
import re
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[2]
SPEC = importlib.util.spec_from_file_location("happy_openwrt_apk", ROOT / "build-signed-apk.py")
APK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(APK)
STAGE = APK.STAGE
TARGET = "linux-amd64"
ARCH = "x86_64"


def tar_bytes(rows):
    result = io.BytesIO()
    with gzip.GzipFile(fileobj=result, filename="", mode="wb", mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w|", format=tarfile.USTAR_FORMAT) as out:
            for name, perms, data in rows:
                out.addfile(STAGE.archive_member("./" + name, perms, len(data)), io.BytesIO(data))
    return result.getvalue()


def make_ipk(binary, approved, version):
    if not APK.VERSION.fullmatch(version) or not STAGE.SHA256.fullmatch(approved):
        raise ValueError("invalid version or independently approved digest")
    executable = STAGE.read_input(binary, STAGE.MAX_BINARY)
    if hashlib.sha256(executable).hexdigest() != approved:
        raise ValueError("binary SHA-256 does not match")
    STAGE.check_elf(executable, TARGET)
    config = STAGE.read_input(ROOT / "files/happy.config", 4096)
    if b"option enabled '0'" not in config:
        raise ValueError("factory UCI configuration is not disabled")
    rows = [
        ("etc/config/happy", 0o644, config),
        ("etc/init.d/happy", 0o755, STAGE.read_input(ROOT / "files/happy.init", STAGE.MAX_INIT)),
        ("usr/sbin/happy", 0o755, executable),
    ]
    doc = "usr/share/doc/happy/"
    rows.extend([
        (doc + "manifest.json", 0o644, STAGE.manifest_bytes({"format": "happy-openwrt-24.10-ipk-payload-v1"}, TARGET, rows)),
        (doc + "THIRD_PARTY_NOTICES.md", 0o644, STAGE.read_input(REPO / "THIRD_PARTY_NOTICES.md", 1 << 20)),
        (doc + "xterm-LICENSE.txt", 0o644, STAGE.read_input(REPO / "docs/terminal/xterm-LICENSE.txt", 1 << 20)),
    ])
    license_root = REPO / "docs/reference/licenses"
    for path in sorted(license_root.rglob("*")):
        if path.is_symlink():
            raise ValueError("license symlinks are not supported")
        if path.is_file():
            rows.append((doc + "licenses/" + path.relative_to(license_root).as_posix(), 0o644, STAGE.read_input(path, 1 << 20)))
    data_archive = tar_bytes(sorted(rows))
    size = sum(len(data) for _, _, data in rows)
    control = (
        "Package: happy\n"
        f"Version: {version}\n"
        "Depends: procd, uci, coreutils-stat\n"
        f"Architecture: {ARCH}\n"
        "License: LicenseRef-Happy\n"
        "Section: net\n"
        f"Installed-Size: {size}\n"
        "Description: Happy native private network management\n"
    ).encode()
    metadata = tar_bytes([("control", 0o644, control), ("conffiles", 0o644, b"/etc/config/happy\n")])
    package = tar_bytes([("debian-binary", 0o644, b"2.0\n"), ("control.tar.gz", 0o644, metadata),
                         ("data.tar.gz", 0o644, data_archive)])
    index = control + (
        f"Filename: happy_{version}_{ARCH}.ipk\n"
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


def index_selection(index):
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
            or f["Depends"] != "procd, uci, coreutils-stat" or f["Architecture"] != ARCH
            or f["License"] != "LicenseRef-Happy" or f["Section"] != "net"
            or f["Description"] != "Happy native private network management"
            or f["Filename"] != f"happy_{version}_{ARCH}.ipk"
            or not STAGE.SHA256.fullmatch(f["SHA256sum"])):
        raise ValueError("feed index does not match the supported package")
    for key in ("Installed-Size", "Size"):
        if not re.fullmatch(r"[1-9][0-9]{0,7}", f[key]) or int(f[key]) > 80 << 20:
            raise ValueError("package size out of range")
    return f["Filename"], int(f["Size"]), f["SHA256sum"]


def verify(feed, host, pub, public_digest):
    usign = host_usign(host)
    if (not feed.is_absolute() or feed.resolve(strict=True) != feed or not feed.is_dir()
            or not STAGE.SHA256.fullmatch(public_digest)):
        raise ValueError("absolute canonical feed and independent public key digest required")
    public = STAGE.read_input(pub, 4096)
    if hashlib.sha256(public).hexdigest() != public_digest:
        raise ValueError("public key fingerprint mismatch")
    compressed = STAGE.read_input(feed / "Packages.gz", 16 << 10)
    with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as reader:
        index = reader.read(8193)
    signed = STAGE.read_input(feed / "Packages.sig", 4096)
    filename, size, digest = index_selection(index)
    with tempfile.TemporaryDirectory(prefix="happy-opkg-verify-") as name:
        scratch = Path(name)
        index_file, key_file, signature = (scratch / x for x in ("Packages", "operator.pub", "Packages.sig"))
        for path, data in ((index_file, index), (key_file, public), (signature, signed)):
            path.write_bytes(data)
        subprocess.run([str(usign), "-V", "-m", str(index_file), "-p", str(key_file), "-x", str(signature)],
                       env={"PATH": str(host / "bin") + ":/usr/bin:/bin", "HOME": name, "LANG": "C"},
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       timeout=25, check=True)
    package = STAGE.read_input(feed / filename, 80 << 20)
    if len(package) != size or hashlib.sha256(package).hexdigest() != digest:
        raise ValueError("package disagrees with the signed index")
    return {"package": filename, "packageSha256": digest, "operatorPublicKeySha256": public_digest}


def build(binary, approved, version, host, key, pub, output):
    usign = host_usign(host)
    parent = output.parent
    if not output.is_absolute() or parent.resolve(strict=True) != parent or output.name in ("", ".", ".."):
        raise ValueError("output must be an absolute new feed directory")
    info = parent.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("output parent must be owned with mode 0700")
    if os.path.lexists(output):
        raise FileExistsError("output already exists")
    package, index = make_ipk(binary, approved, version)
    public = STAGE.read_input(pub, 4096)
    filename = f"happy_{version}_{ARCH}.ipk"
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
        artifacts = {
            filename: package,
            "Packages.gz": gzip.compress(index, compresslevel=9, mtime=0),
            "Packages.sig": STAGE.read_input(signature, 4096),
        }
        digests = {name: hashlib.sha256(data).hexdigest() for name, data in artifacts.items()}
        artifacts["manifest.json"] = (json.dumps({
            "format": "happy-openwrt-24.10-signed-opkg-feed-v1", "architecture": ARCH, "version": version,
            "binarySha256": approved, "operatorPublicKeySha256": hashlib.sha256(public).hexdigest(),
            "deviceQualification": "not-run", "artifacts": digests,
        }, sort_keys=True, indent=2) + "\n").encode()
        output.mkdir(mode=0o700)
        try:
            for name, data in artifacts.items():
                fd = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "wb") as entry:
                    entry.write(data)
                    entry.flush()
                    os.fsync(entry.fileno())
            for path in (output, parent):
                fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        except BaseException:
            shutil.rmtree(output)
            raise
    return digests[filename]


def verify_main(argv):
    parser = argparse.ArgumentParser(description="Verify a copied Happy IPK feed without installing or accessing a network.")
    for name in ("feed", "imagebuilder-host", "public-key"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--public-key-sha256", required=True)
    opts = parser.parse_args(argv)
    try:
        result = verify(opts.feed, opts.imagebuilder_host, opts.public_key, opts.public_key_sha256)
    except (OSError, ValueError, EOFError, zlib.error, subprocess.SubprocessError) as error:
        parser.exit(1, f"OpenWrt IPK feed verification refused ({type(error).__name__}).\n")
    print(json.dumps(result, sort_keys=True))


def main():
    if sys.argv[1:2] == ["--verify"]:
        return verify_main(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "imagebuilder-host", "signing-key", "public-key", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--version", required=True)
    args = parser.parse_args()
    try:
        digest = build(args.binary, args.sha256, args.version, args.imagebuilder_host,
                       args.signing_key, args.public_key, args.output)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"OpenWrt IPK feed build refused or unconfirmed ({type(error).__name__}); verify output.\n")
    print(f"verified_ipk_sha256 {digest}")


if __name__ == "__main__":
    main()
