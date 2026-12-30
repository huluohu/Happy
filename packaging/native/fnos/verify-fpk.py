#!/usr/bin/env python3
"""Read back a received fnOS package, unsigned or developer-signed, without executing or extracting it."""
import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import tarfile
import zlib

HERE = Path(__file__).resolve().parent
builder = runpy.run_path(str(HERE / "build-fpk.py"))
cohort = runpy.run_path(str(HERE.parents[2] / "scripts/verify-platform-cohort.py"))
project = builder["project"]
custody = project["custody"]
need = project["need"]


def verify_received(directory, pin, *, include_native_archive=False, retain=None, signed=False):
    # The independently approved receipt is the sole trust input. Its old
    # absolute artifact path is metadata, never a path to resolve or open.
    need(cohort["H"].fullmatch(pin), "expected an independently reviewed receipt digest")
    with ExitStack() as stack:
        uid, edges = os.geteuid(), []
        root = custody["held_path"](stack, custody["components"](directory), uid, edges)
        top = len(edges) - 1
        info = os.fstat(root)
        need(info.st_uid == uid and not info.st_mode & 0o022, "use an owned private handoff directory")

        def checked(name, expected, limit):
            need(cohort["H"].fullmatch(expected), "invalid package digest")
            fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=root)
            stack.callback(os.close, fd)
            st = os.fstat(fd)
            need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 < st.st_size <= limit
                 and st.st_uid == uid and not st.st_mode & 0o022, "invalid received file")
            edges.append((root, name, fd, custody["stamp"](st)))
            stream = stack.enter_context(open(f"/proc/self/fd/{fd}", "rb"))
            need(os.path.samestat(st, os.fstat(stream.fileno()))
                 and hashlib.file_digest(stream, "sha256").hexdigest() == expected,
                 "received digest differs")
            stream.seek(0)
            custody["unchanged"](edges)
            return stream

        receipt = cohort["obj"](checked("fnos.json", pin, 64 << 10).read((64 << 10) + 1))
        # A signed package is a different artifact: the receipt names the
        # approved signer and no unsigned receipt may pass for it, nor the reverse.
        certificate = builder["read_certificate"]() if signed else None
        keys = {"source", "tree", "binaries", "artifacts", "fnpackSHA256",
                "lockSHA256", "nativeArchiveSHA256", "version", "signed"} | ({"certificateSHA256"} if signed else set())
        need(set(receipt) == keys and receipt["signed"] is signed and receipt["fnpackSHA256"] == builder["FNPACK"]
             and cohort["REV"].fullmatch(receipt["source"]) and cohort["REV"].fullmatch(receipt["tree"])
             and cohort["H"].fullmatch(receipt["nativeArchiveSHA256"])
             and set(receipt["binaries"]) == {"amd64"} and cohort["H"].fullmatch(receipt["binaries"]["amd64"])
             and (not signed or receipt["certificateSHA256"] == builder["certificate_digest"](certificate)),
             "invalid fnOS producer receipt")
        version = receipt["version"]
        project["metadata"](version)
        name = f"Happy-{version}-x86{'' if signed else '-unsigned'}.fpk"
        need(set(os.listdir(root)) == {"fnos.json", "Happy.lock.json", name}, "expected just the received trio")
        row, = receipt["artifacts"]
        need(set(row) == {"platform", "architecture", "path", "sha256"} and
             (row["platform"], row["architecture"]) == ("fnos", "amd64")
             and isinstance(row["path"], str) and row["path"].startswith("/") and "\0" not in row["path"]
             and row["path"].endswith("/" + name) and all(part not in ("", ".", "..")
             for part in row["path"][1:].split("/")), "unexpected fnOS artifact role or filename")
        lock = cohort["obj"](checked("Happy.lock.json", receipt["lockSHA256"], 4 << 20).read((4 << 20) + 1))
        need(set(lock) == {"format", "sourceCommit", "sourceTree", "archiveSHA256", "version", "members"}
             and lock["format"] == "happy-fnos-project-v1" and lock["version"] == version
             and lock["archiveSHA256"] == receipt["nativeArchiveSHA256"], "project lock differs")
        wanted = receipt["binaries"]["amd64"]
        builder["match"](lock, {"sourceCommit": receipt["source"], "sourceTree": receipt["tree"]},
                         {"sha256": wanted})
        package = checked(name, row["sha256"], builder["LIMIT"])
        # Anchor the standard verifier's fixed leaf in the held directory.
        need(builder["verify"](Path(f"/proc/self/fd/{root}") / name, lock, certificate) == row["sha256"],
             "FPK differs from approved receipt")
        with tarfile.open(fileobj=package, mode="r:gz") as outer:
            with cohort["select"](outer, "app.tgz", 64 << 20) as member, \
                    tarfile.open(fileobj=member, mode="r:gz") as inner:
                cohort["binary"](inner, "bin/happy", "amd64", wanted)
        custody["unchanged"](edges)
        result = dict(status="signed_fpk_verified" if signed else "unsigned_fpk_verified", signed=signed,
                      filename=name, sha256=row["sha256"], version=version, source=receipt["source"],
                      tree=receipt["tree"], happySHA256=wanted, lockSHA256=receipt["lockSHA256"], receiptSHA256=pin)
        if signed:
            result["certificateSHA256"] = receipt["certificateSHA256"]
        if include_native_archive:
            result["nativeArchiveSHA256"] = receipt["nativeArchiveSHA256"]
        if retain is not None:
            def before_publish():
                # Sibling drafts can change ancestor times/link counts. Bind
                # their identities and permissions; require exact stamps for
                # the received root and all three open files, including ctime.
                for parent, name, child, original in edges[:top]:
                    need(custody["stamp"](os.fstat(child))[:5] == original[:5]
                         == custody["stamp"](os.stat(name, dir_fd=parent, follow_symlinks=False))[:5],
                         "fnOS handoff ancestor changed before publication")
                custody["unchanged"](edges[top:])
                need(set(os.listdir(root)) == {"fnos.json", "Happy.lock.json", result["filename"]},
                     "fnOS handoff contents changed before publication")

            retain.callback(stack.pop_all().close)
            return result, before_publish
        return result


def release_seal_rows(raw):
    try:
        lines = raw.decode("ascii").splitlines(keepends=True)
    except UnicodeError:
        raise ValueError("invalid release checksum text") from None
    rows = {}
    for line in lines:
        item = re.fullmatch(r"([a-f0-9]{64})  ([A-Za-z0-9][A-Za-z0-9._+\-]{0,254})\n", line)
        need(item is not None and item[2] not in rows, "invalid or duplicate release checksum row")
        rows[item[2]] = item[1]
    need(bool(rows) and list(rows) == sorted(rows) and "release.json" in rows,
         "invalid release seal ordering or missing manifest")
    return rows


def release_inputs(manifest, rows, tag):
    need(re.fullmatch(r"v(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}", tag)
         and tag != "v0.0.0" and len(tag) <= 11
         and manifest.get("version") == tag and manifest.get("mode") == "release"
         and manifest.get("nasSigned") is False and manifest.get("openwrtSigned") is True
         and manifest.get("qnapFreshOnly") is True
         and type(manifest.get("fnosSigned", False)) is bool
         and cohort["REV"].fullmatch(manifest["sourceCommit"])
         and cohort["REV"].fullmatch(manifest["sourceTree"]), "wrong formal release tag, source or policy")
    files, products = manifest["files"], manifest["products"]
    need(type(files) is dict and "release.json" not in files
         and files == {name: digest for name, digest in rows.items() if name != "release.json"}
         and type(products) is dict and set(products) == {"amd64", "arm64"}
         and all(cohort["H"].fullmatch(pin) for pin in products.values())
         and products["amd64"] != products["arm64"], "release manifest differs from the sealed assets")
    version = tag[1:]
    signed = manifest.get("fnosSigned", False)
    name = f"Happy-{version}-x86{'' if signed else '-unsigned'}.fpk"
    return dict(filename=name, version=version, source=manifest["sourceCommit"], tree=manifest["sourceTree"],
                signed=signed,
                sha256=files[name], lockSHA256=files["Happy.lock.json"], receiptSHA256=files["fnos.json"],
                nativeArchiveSHA256=files[f"happy-native-{tag}-linux-amd64.tar.gz"],
                happySHA256=products["amd64"])


def load_release_inputs(directory, tag, pin):
    # The independent trust input is the checksum document's SHA-256, not
    # a hash computed from the release files being verified.
    need(cohort["H"].fullmatch(pin), "expected an independently approved release seal digest")
    with ExitStack() as stack:
        uid, edges = os.geteuid(), []
        root = custody["held_path"](stack, custody["components"](directory), uid, edges)
        held = Path(f"/proc/self/fd/{root}")
        checksums = project["reviewed"](held/"SHA256SUMS.release", pin, 128 << 10)
        rows = release_seal_rows(checksums)
        manifest = cohort["obj"](project["reviewed"](held/"release.json", rows["release.json"], 128 << 10))
        expected = release_inputs(manifest, rows, tag)
        custody["unchanged"](edges)
    return expected, rows["release.json"]


def verify_publisher(pin, key_hex, fingerprint, signature_hex):
    if key_hex is None and fingerprint is None and signature_hex is None:
        return None
    need(all(isinstance(value, str) and re.fullmatch("[0-9a-f]{%d}" % size, value)
             for value, size in ((pin, 64), (key_hex, 64), (fingerprint, 64), (signature_hex, 128))),
         "expected explicit Happy receipt signature, key and independent fingerprints")
    key = bytes.fromhex(key_hex)
    need(hashlib.sha256(key).hexdigest() == fingerprint, "Happy publisher differs")
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        raise ValueError("Ed25519 support required") from None
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(
            bytes.fromhex(signature_hex), b"Happy/fnOS/unsigned-receipt/v1\x00" + bytes.fromhex(pin))
    except (InvalidSignature, UnsupportedAlgorithm):
        raise ValueError("Happy receipt signature not verified") from None
    return fingerprint


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--directory", required=True, action=custody["StoreOnce"])
    parser.add_argument("--receipt-sha256", action=custody["StoreOnce"])
    parser.add_argument("--signed", action="store_true",
                        help="expect the fnOS developer signature, as the release's fnosSigned policy states")
    parser.add_argument("--release-directory", action=custody["StoreOnce"],
                        help="directory with original SHA256SUMS.release and release.json, outside the received trio")
    parser.add_argument("--release-tag", action=custody["StoreOnce"])
    parser.add_argument("--release-seal-sha256", action=custody["StoreOnce"],
                        help="independently approved SHA-256 of SHA256SUMS.release")
    parser.add_argument("--happy-public-key", action=custody["StoreOnce"], help="raw Ed25519 public key, lowercase hex")
    parser.add_argument("--happy-key-sha256", action=custody["StoreOnce"], help="independently pinned public key digest")
    parser.add_argument("--happy-receipt-signature", action=custody["StoreOnce"],
                        help="detached Happy receipt signature, lowercase hex; NOT an fnOS signature")
    args = parser.parse_args(argv)
    release = (args.release_directory, args.release_tag, args.release_seal_sha256)
    sealed = all(value is not None for value in release)
    if (any(value is not None for value in release) and not sealed) or sealed == (args.receipt_sha256 is not None):
        parser.error("supply either --receipt-sha256 or all three --release-* options")
    expected = None
    pin = args.receipt_sha256
    if sealed:
        try:
            expected, manifest_pin = load_release_inputs(*release)
            pin = expected["receiptSHA256"]
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
            parser.exit(1, "Formal fnOS release seal not verified. Check the independently approved digest, tag and original release files.\n")
    try:
        publisher = verify_publisher(pin, args.happy_public_key,
                                     args.happy_key_sha256, args.happy_receipt_signature)
    except ValueError:
        parser.exit(1, "Happy receipt signature not verified. Check the independent pins, proof and Ed25519 support.\n")
    try:
        if expected is None:
            report = verify_received(args.directory, pin, signed=args.signed)
        else:
            report = verify_received(args.directory, pin, include_native_archive=True, signed=expected["signed"])
            need(all(report[k] == expected[k] for k in expected), "fnOS trio differs from the selected formal release")
            report.update(releaseTag=args.release_tag, releaseSealSHA256=args.release_seal_sha256,
                          releaseManifestSHA256=manifest_pin)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError,
            tarfile.TarError, EOFError, zlib.error):
        parser.exit(1, "fnOS handoff not verified. Check the approved receipt and three files.\n")
    if publisher is not None:
        report["happyReceiptSignerSHA256"] = publisher
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
