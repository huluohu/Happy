"""Offline OpenWrt feed conventions and bounded public input readers."""
import argparse
import base64
import os
import re
import stat
import subprocess


ARCH = {"amd64": "x86_64", "arm64": "aarch64_generic"}
PUBLIC_ASSETS = {"APK": "happy-openwrt-apk.pem", "INDEX": "happy-openwrt-index.pem", "IPK": "happy-openwrt-ipk.pub"}


VERSION = re.compile(r"v(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def package_name(version, label, kind):
    release = version[1:]+"-r0"
    return f"happy-{release}-{label}.apk" if kind == "apk" else f"happy_{release}_{label}.ipk"


def public_der(data):
    require(re.fullmatch(rb"-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\r?\n?", data),
            "expected one public PEM key")
    return subprocess.run(["openssl", "pkey", "-pubin", "-outform", "DER"], input=data,
                          capture_output=True, check=True, timeout=10,
                          env={"PATH": os.environ.get("PATH", os.defpath)}).stdout


def require_apk_keys(apk, index):
    require(public_der(apk) != public_der(index), "package and index public keys must be distinct")


def usign_key_id(key):
    lines = key.splitlines()
    require(len(lines) == 2 and lines[0].startswith(b"untrusted comment:"), "expected usign public key")
    raw = base64.b64decode(lines[1], validate=True)
    require(len(raw) == 42 and raw[:2] == b"Ed", "expected usign Ed25519 public key")
    # usign -F -p: the 8-byte key ID immediately after the algorithm marker.
    return raw[2:10].hex()


def input_stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read_input(path, limit, *, observed=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError("input is not a bounded regular file")
        # Bound allocation to actual file size while detecting an extra byte.
        content = stream.read(info.st_size + 1)
        after = os.fstat(stream.fileno())
        if (len(content) != info.st_size or after.st_size != info.st_size
                or after.st_mtime_ns != info.st_mtime_ns or after.st_ctime_ns != info.st_ctime_ns):
            raise ValueError("input changed during read")
        if observed is not None:
            pin = input_stamp(info)
            if input_stamp(after) != pin:
                raise ValueError("input changed during read")
            observed.append((path, pin))
        return content


class SingleInput(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            raise argparse.ArgumentError(self, "provide each staging input only once")
        setattr(namespace, self.dest, values)
