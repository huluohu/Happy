#!/usr/bin/env python3
"""Propose detached same-run product evidence. No build, install or publication."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat

ROOT = Path(__file__).resolve().parents[1]
ARCHES = ("amd64", "arm64")
FORMAT = "happy-docker-native-inputs-v1"
HASH = re.compile(r"[0-9a-f]{64}")


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pin(value):
    return isinstance(value, str) and HASH.fullmatch(value) is not None and value != "0"*64


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)+"\n").encode("ascii")


def stat_key(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def observed(path):
    named = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISREG(named.st_mode) and named.st_nlink == 1,
         "expected bounded, canonical product input")
    return stat_key(named)


def read(path, cap):
    before = observed(path)
    need(0 < before[3] <= cap, "unexpected product input size")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags), "rb") as source:
        need(stat_key(os.fstat(source.fileno())) == before, "product input changed before read")
        raw = source.read(before[3]+1)
        need(len(raw) == before[3] and stat_key(os.fstat(source.fileno())) == before,
             "product input changed while reading")
    need(observed(path) == before, "product input path changed")
    return raw, before


def descriptor(identity, epoch, desktop_raw, desktop, expected_names, rows):
    # Called only with the exact desktop bytes already pinned by the producer.
    need(set(identity) == {"version", "sourceCommit", "sourceTree"}
         and type(epoch) is int and 0 <= epoch < 1 << 33, "wrong source identity")
    need(type(desktop) is dict and set(desktop) == {*identity, "products", "webDistSHA256", "files"}
         and all(desktop.get(key) == value for key, value in identity.items()),
         "desktop source or version differs")
    products, files, web = desktop["products"], desktop["files"], desktop["webDistSHA256"]
    need(type(products) is dict and set(products) == set(ARCHES) and all(pin(value) for value in products.values())
         and len(set(products.values())) == 2 and pin(web)
         and type(files) is dict and set(files) == expected_names and all(pin(value) for value in files.values())
         and set(rows) == set(ARCHES), "invalid desktop or detached roster")
    for arch, row in rows.items():
        name = f"happy-{identity['version']}-linux-{arch}.tar.gz"
        need(type(row) is dict and set(row) == {"archiveSHA256", "recordSHA256", "elfSHA256", "elfBytes"}
             and pin(row["recordSHA256"]) and row["archiveSHA256"] == files[name]
             and row["elfSHA256"] == products[arch] and type(row["elfBytes"]) is int
             and 64 <= row["elfBytes"] <= 64 << 20, "wrong detached product metadata")
    need(len({row[field] for row in rows.values() for field in ("archiveSHA256","recordSHA256","elfSHA256")}) == 6,
         "duplicated detached inputs")
    return dict(format=FORMAT, **identity, sourceDateEpoch=epoch, desktopSHA256=sha(desktop_raw),
                webDistSHA256=web, products=rows)


def prepare(tag, desktop_pin, output):
    native = runpy.run_path(str(ROOT/"scripts/native-packages.py"))
    release = runpy.run_path(str(ROOT/"scripts/release-downloads.py"))
    portable = runpy.run_path(str(ROOT/"scripts/build-docker-native.py"))["portable_program"]
    need(pin(desktop_pin), "expected separately captured desktop.json digest")
    release["numeric"](tag)
    source = native["source_identity"]()
    identity = dict(version=tag, sourceCommit=source["sourceCommit"], sourceTree=source["sourceTree"])
    packages = ROOT/"bin/packages"
    desktop_path = packages/"desktop.json"
    desktop_raw, stamp = read(desktop_path, 64 << 10)
    need(sha(desktop_raw) == desktop_pin, "unexpected desktop.json digest")
    desktop = native["parse_closed_json"](desktop_raw)
    originals, rows, originals_raw = {desktop_path:stamp}, {}, {}
    for arch in ARCHES:
        prefix = f"happy-{tag}-linux-{arch}"
        archive = packages/(prefix+".tar.gz")
        record = native["record_path"](ROOT, tag, arch, "product")
        loose = packages/prefix/"happy"
        originals[loose] = observed(loose)
        raw, originals[record] = read(record, 1 << 20)
        record_pin = sha(raw)
        product = native["_verified_program"](ROOT, tag, arch, "product", source, None, offline_metadata=True)
        web = native["product_web_pin"](ROOT, tag, arch, product)
        need(product["verificationSHA256"] == record_pin and web is not None
             and web == desktop["webDistSHA256"], "detached V2 frontend or record differs")
        blob, originals[archive] = read(archive, 96 << 20)
        archive_pin = sha(blob)
        need(archive_pin == desktop["files"][archive.name], "unexpected desktop portable archive digest")
        binary = portable(blob, prefix)
        need(sha(binary) == product["sha256"] and len(binary) == originals[loose][3],
             "portable executable differs from the checked original Linux product")
        rows[arch] = dict(archiveSHA256=archive_pin, recordSHA256=record_pin,
                          elfSHA256=product["sha256"], elfBytes=len(binary))
        originals_raw[f"{arch}-product.json"] = raw
        del binary, blob
    exact = descriptor(identity, source["sourceDateEpoch"], desktop_raw, desktop,
                       release["linux_names"](tag)|{"SHA256SUMS"}, rows)
    raw = encode(exact)

    def unchanged():
        need(native["source_identity"]() == source
             and all(observed(path) == state for path, state in originals.items()), "source or input changed")

    unchanged()
    need(output.is_absolute() and output.parent.resolve(strict=True) == output.parent
         and output.name not in ("", ".", "..") and not output.is_relative_to(ROOT),
         "expected new detached output outside checkout")
    parent = output.parent.lstat()
    need(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid() and not parent.st_mode & 0o022,
         "untrusted detached staging parent")
    output.mkdir(mode=0o700)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
    dfd = os.open(output, flags)
    try:
        def write(name, data):
            fd = os.open(name, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                         0o600, dir_fd=dfd)
            with os.fdopen(fd, "wb") as sink:
                need(sink.write(data) == len(data), "incomplete detached evidence")
                sink.flush()
                os.fsync(sink.fileno())
        for name, data in originals_raw.items():
            write(name, data)
        unchanged()
        write("docker-native-inputs.json", raw)
        os.fsync(dfd)
        need(os.path.samestat(os.fstat(dfd), output.lstat())
             and set(os.listdir(dfd)) == {"docker-native-inputs.json", *originals_raw},
             "detached output changed")
        unchanged()
    finally:
        os.close(dfd)
    return sha(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--version", required=True)
    parser.add_argument("--desktop-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        print(prepare(args.version, args.desktop_sha256, args.output))
    except (OSError, ValueError, TypeError, AttributeError, KeyError, RuntimeError, EOFError) as exc:
        parser.exit(1, f"Detached Docker native inputs refused: {type(exc).__name__}.\n")


if __name__ == "__main__":
    main()
