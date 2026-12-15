#!/usr/bin/env python3
"""Restore only the verified same-run inputs used by the native NAS builders."""
import argparse
from contextlib import contextmanager
import ctypes
import hashlib
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
RELEASE = runpy.run_path(str(ROOT/"scripts/build-release-native-oci.py"))
PRODUCER, NATIVE = RELEASE["PRODUCER"], RELEASE["NATIVE"]
need = RELEASE["need"]
ARCHES = RELEASE["ARCHES"]
LIMIT = 128 << 20
CHUNK = 1 << 20


def runner_identity(root, source, env):
    # This is checked separately from the recorded path; artifact download
    # IDs are pinned by the caller in this run, not inferred from file names.
    need(env.get("GITHUB_WORKSPACE") == str(root) and env.get("GITHUB_SHA") == source["sourceCommit"],
         "expected this exact GitHub Actions checkout and commit")


def input_plan(root, tag, desktop, evidence, seal, products, *, read=PRODUCER["read"]):
    # verified_inputs checked the full envelope. Reread the pinned bytes to
    # select the AMD64 systemd archive the stock fnOS builder actually opens.
    raw, _ = read(evidence/"docker-native-inputs.json", 64 << 10)
    need(PRODUCER["pin"](seal) and PRODUCER["sha"](raw) == seal, "detached native evidence changed")
    proof = NATIVE["parse_closed_json"](raw)
    raw, _ = read(desktop/"desktop.json", 64 << 10)
    need(PRODUCER["sha"](raw) == proof["desktopSHA256"], "desktop evidence changed")
    desktop_meta = NATIVE["parse_closed_json"](raw)
    need(set(products) == set(ARCHES), "both independently verified Linux products required")
    archive = NATIVE["archive_names"](tag, amd64_only=True)[1][0]
    pin = desktop_meta["files"][archive]
    need(PRODUCER["pin"](pin), "expected original AMD64 systemd archive digest")
    result = {Path(archive): (desktop/archive, pin, LIMIT, 0o600)}
    for arch in ARCHES:
        current, expected = products[arch], proof["products"][arch]
        portable = Path(f"happy-{tag}-linux-{arch}")/"happy"
        record_path = NATIVE["record_path"](root, tag, arch, "product").relative_to(root/"bin/packages")
        original = evidence/(arch+"-product.json")
        raw, _ = read(original, 1 << 20)
        row = NATIVE["parse_closed_json"](raw)
        # Do not stat producer-supplied paths. The original byte-for-byte
        # record must already point exactly at the eventual local program.
        need(row["path"] == str(root/"bin/packages"/portable),
             "original build record absolute path differs from this checkout")
        need(PRODUCER["sha"](raw) == expected["recordSHA256"] == current["verificationSHA256"]
             and row["sha256"] == current["sha256"] == expected["elfSHA256"]
             and row["format"] == "happy-native-build-verification-v2"
             and row["environment"]["GOARCH"] == current["arch"] == arch
             and row["webDistSHA256"] == proof["webDistSHA256"]
             and type(row["size"]) is int and row["size"] == expected["elfBytes"],
             "original V2 native product proof changed")
        result[portable] = (Path(current["path"]), expected["elfSHA256"], 64 << 20, 0o755)
        result[record_path] = (original, expected["recordSHA256"], 1 << 20, 0o600)
    return result


def copy_bytes(source, destination, size, pin):
    digest = hashlib.sha256()
    remaining = size
    while remaining:
        block = source.read(min(CHUNK, remaining))
        need(block and len(block) <= remaining, "incomplete original native input")
        digest.update(block)
        need(destination.write(block) == len(block), "short native input write")
        remaining -= len(block)
    need(not source.read(1) and digest.hexdigest() == pin, "native input bytes differ from approved digest")


def stream_to(src, dst, pin, limit, mode):
    prior = PRODUCER["observed"](src)
    need(0 < prior[3] <= limit, "native input size exceeds its bound")
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(src, flags), "rb") as opened, dst.open("xb") as target:
        need(PRODUCER["stat_key"](os.fstat(opened.fileno())) == prior, "native input changed before copying")
        os.fchmod(target.fileno(), mode)
        copy_bytes(opened, target, prior[3], pin)
        target.flush()
        os.fsync(target.fileno())
        need(PRODUCER["stat_key"](os.fstat(opened.fileno())) == prior, "native input changed during copying")
    need(PRODUCER["observed"](src) == prior, "native input path was replaced")
    return prior


@contextmanager
def held_directory(path):
    RELEASE["closed_directory"](path)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        def check():
            info = os.fstat(fd)
            named = path.lstat()
            need(path.resolve(strict=True) == path and os.path.samestat(info,named)
                 and info.st_mode == named.st_mode and info.st_uid == named.st_uid == os.geteuid()
                 and stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022,
                 "native staging directory custody changed")
        check()
        yield fd, check
        check()
    finally:
        os.close(fd)


def publish_new(source_fd, destination_fd):
    try:
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except AttributeError:
        raise OSError("native staging requires Linux renameat2(RENAME_NOREPLACE)") from None
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(source_fd, b"packages", destination_fd, b"packages", 1) != 0:
        raise OSError(ctypes.get_errno(), "cannot install native staging into a fresh bin/packages")


def observe_output(directory, files):
    pending = set(files)
    folders = {p for relative in pending for p in relative.parents if p != Path(".")}
    need(set(p.relative_to(directory) for p in directory.rglob("*")) == pending | folders,
         "unexpected staged NAS input roster")
    for parent in {directory, *(directory/p for p in folders)}:
        RELEASE["closed_directory"](parent)
    result = {}
    for relative, (_, pin, limit, mode) in files.items():
        path = directory/relative
        prior = PRODUCER["observed"](path)
        need(0 < prior[3] <= limit and stat.S_IMODE(prior[2]) == mode, "unconfirmed staged NAS input")
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path, flags), "rb") as opened:
            need(PRODUCER["stat_key"](os.fstat(opened.fileno())) == prior
                 and hashlib.file_digest(opened, "sha256").hexdigest() == pin
                 and PRODUCER["stat_key"](os.fstat(opened.fileno())) == prior,
                 "staged NAS file changed")
        need(PRODUCER["observed"](path) == prior, "staged NAS file was replaced")
        result[relative] = prior
    return result


def stage(tag, desktop, evidence, seal, env):
    source = NATIVE["source_identity"](ROOT)
    runner_identity(ROOT, source, env)
    RELEASE["DESKTOP"]["numeric"](tag)
    runner_temp = Path(env["RUNNER_TEMP"])
    RELEASE["closed_directory"](runner_temp)
    need(all(p != runner_temp and p.is_relative_to(runner_temp) for p in (desktop,evidence)),
         "use separately downloaded artifacts within private RUNNER_TEMP")
    bin_dir, output = ROOT/"bin", ROOT/"bin/packages"
    need(not os.path.lexists(output), "expected a fresh checkout with no bin/packages")
    with tempfile.TemporaryDirectory(prefix="happy-nas-verify-", dir=runner_temp) as temporary:
        scratch = Path(temporary)
        with RELEASE["verified_inputs"](tag, desktop, evidence, scratch, seal) as (current, products, verify):
            need(source == current, "NAS staging checkout moved")
            files = input_plan(ROOT, tag, desktop, evidence, seal, products)
            try:
                bin_dir.mkdir(mode=0o700)
            except FileExistsError:
                pass
            with held_directory(bin_dir) as (bin_fd, check_bin):
                with tempfile.TemporaryDirectory(prefix=".happy-nas-stage-", dir=bin_dir) as work_name:
                    work = Path(work_name)
                    with held_directory(work) as (work_fd, check_work):
                        ready = work/"packages"
                        ready.mkdir(mode=0o700)
                        inputs = {}
                        for relative, (src, pin, limit, mode) in files.items():
                            dst = ready/relative
                            dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                            inputs[src] = stream_to(src, dst, pin, limit, mode)
                        recorded = observe_output(ready, files)

                        def check():
                            verify()
                            check_bin()
                            check_work()
                            need(all(PRODUCER["observed"](p) == s for p, s in inputs.items()),
                                 "an original NAS input changed")

                        check()
                        publish_new(work_fd, bin_fd)
                        check()
                        need(observe_output(output, files) == recorded, "published NAS staging custody changed")
                        for arch in ARCHES:
                            product = NATIVE["_verified_program"](ROOT, tag, arch, "product", source,
                                                                 None, offline_metadata=True)
                            need(all(product[k] == products[arch][k] for k in ("sha256", "verificationSHA256",
                                     "sourceCommit", "sourceTree", "arch", "goVersion")),
                                 "staged original native build verification differs")
                        check()
                        need(observe_output(output, files) == recorded, "published NAS inputs changed during verification")


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--version", required=True)
    parser.add_argument("--desktop", type=Path, required=True)
    parser.add_argument("--detached", type=Path, required=True)
    parser.add_argument("--seal", required=True)
    args = parser.parse_args()
    try:
        stage(args.version, args.desktop, args.detached, args.seal, os.environ)
    except (OSError, ValueError, RuntimeError, KeyError, AttributeError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"NAS staging refused: {error}\n")


if __name__ == "__main__":
    main()
