#!/usr/bin/env python3
"""Compare two externally approved QDK 2.5.4 offline CMS outputs to the reviewed fresh pair."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
project = runpy.run_path(str(HERE/"prepare-qdk-project.py"))
cohort = runpy.run_path(str(HERE.parents[2]/"scripts/verify-platform-cohort.py"))
need, stamp = project["need"], project["stamp"]


def openssl(*argv, data):
    return subprocess.run(["/usr/bin/openssl", *argv], input=data, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=True, timeout=20,
                          env={"LANG":"C", "OPENSSL_CONF":"/dev/null"}).stdout


def certificate(raw, pin):
    der = openssl("x509", "-outform", "DER", data=raw)
    need(hashlib.sha256(der).hexdigest() == pin and
         openssl("x509", "-inform", "DER", "-outform", "PEM", data=der) == raw,
         "expected one canonical approved public certificate")
    return raw


def verify_cms(message, expected, root, leaf):
    # Scope: one directly issued code-signing leaf, no bundled chain or
    # second identity. Neither system trust nor the package chooses a signer.
    with tempfile.TemporaryDirectory() as scratch:
        ca, signer, embedded, verified = [Path(scratch)/n for n in ("root", "leaf", "embedded", "verified")]
        ca.write_bytes(root)
        signer.write_bytes(leaf)
        encoded = openssl("cms", "-cmsout", "-outform", "SMIME", "-certsout", str(embedded), data=message)
        need(encoded == message and embedded.read_bytes() == leaf, "unexpected CMS or certificate set")
        content = openssl("cms", "-verify", "-verify_retcode", "-binary", "-nointern",
                          "-certfile", str(signer), "-CAfile", str(ca), "-no-CApath", "-no-CAstore",
                          "-purpose", "codesign", "-auth_level", "2", "-signer", str(verified), data=message)
        need(verified.read_bytes() == leaf and content == expected, "different signer or QDK content digest")


def compare(unsigned, signed, root, leaf):
    # QDK's add_code_signing inserts exactly one typed record before
    # the 100-byte trailer. qpkg_encrypt rewrites the checksum field.
    end = len(unsigned)-100
    area = memoryview(signed)[end:-100]
    need(9 < len(area) <= (1 << 20) and area[:4] == b"QDK\xfe" and area[-1] == 255
         and int.from_bytes(area[4:8], "big") == len(area)-9
         and signed[-50:] == unsigned[-50:] and signed[-100:-60] == unsigned[-100:-60]
         and re.fullmatch(rb" *[0-9]+ *", signed[-60:-50])
         and memoryview(signed)[:end] == memoryview(unsigned)[:end],
         "signed wrapper, contents, version or trailer differs")
    # The legacy CMS carries SHA-1 only. Both whole-package SHA-256
    # approvals and the exact byte comparison above are mandatory.
    verify_cms(bytes(area[8:-1]), hashlib.sha1(memoryview(unsigned)[:end]).digest(), root, leaf)


def verify(args):
    binaries = {"amd64":args.amd64_sha256, "arm64":args.arm64_sha256}
    approved = {"amd64":args.amd64_signed_sha256, "arm64":args.arm64_signed_sha256}
    need(all(cohort["H"].fullmatch(s) for s in (*binaries.values(), *approved.values(),
             args.root_ca_der_sha256, args.signer_der_sha256, args.receipt_sha256))
         and args.root_ca_der_sha256 != args.signer_der_sha256
         and all(cohort["REV"].fullmatch(s) for s in (args.revision, args.tree)),
         "missing independent approvals")
    source = dict(source=args.revision, tree=args.tree, binaries=binaries)
    requested = [getattr(args, key, None) is not None
                 for key in ("review_dir", "x86_64", "arm_64", "expected_profile")]
    records = None
    held = {}
    if any(requested):
        need(all(requested) and args.expected_profile in ("ordinary", "local-actor")
             and binaries["amd64"] != binaries["arm64"], "supply the complete project review set")
        # Use the same closed rosters as the unsigned receiver. This imports
        # local source tools only; no program from either package is executed.
        pair = runpy.run_path(str(HERE/"build-pair.py"))
        for target in ("x86_64", "arm_64"):
            path = args.review_dir/target/"review.json"
            need(path.is_absolute() and path.resolve(strict=True) == path, "invalid project review path")
            for p in (args.review_dir, path.parent, path):
                held.setdefault(p, stamp(p.lstat()))
        records = pair["reviewed_inputs"](args)
    rows, evidence, snapshot = cohort["received_qnap"](args.pair, args.receipt_sha256, source, verify=True)
    cohort["qdk_pair"](evidence)
    need(all(r["qpkgVersion"] == args.version and r["minimumQTS"] == args.minimum_qts for r in evidence),
         "unexpected version or minimum firmware")
    signed = args.signed_dir
    held[signed] = stamp(signed.lstat())
    need(signed.resolve(strict=True) == signed and signed != args.pair.parent and
         {p.name for p in signed.iterdir()} == {Path(row["path"]).name for row in rows},
         "expected separate signed pair only")

    def read(path, limit):
        need(path.resolve(strict=True) == path, "noncanonical input")
        held[path] = stamp(path.lstat())
        fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
        try:
            return project["read_regular"](path.name, fd, limit)
        finally:
            os.close(fd)

    root = certificate(read(args.root_ca, 65536), args.root_ca_der_sha256)
    leaf = certificate(read(args.signer, 65536), args.signer_der_sha256)
    for row in rows:
        arch, path = row["architecture"], Path(row["path"])
        original = read(path, 142 << 20)
        result = read(signed/path.name, 143 << 20)
        need(project["digest"](original) == row["sha256"] and project["digest"](result) == approved[arch],
             "package bytes differ from approvals")
        compare(original, result, root, leaf)
        del original, result
    details = {}
    if records is not None:
        actor = pair["reviewed_profile"](records, evidence)
        need(actor == (args.expected_profile == "local-actor") and pair["reviewed_inputs"](args) == records,
             "signed pair differs from the expected project profile")
        details = dict(expectedProfile=args.expected_profile, reviewedProjects={
            arch:dict(qdkArch=r["qdkArch"], reviewSHA256=getattr(args, r["qdkArch"]), files=r["files"])
            for arch, r in records.items()})
    need(cohort["received_qnap"](args.pair, args.receipt_sha256, source)[2] == snapshot and
         all(p.resolve(strict=True) == p and stamp(p.lstat()) == pin for p,pin in held.items()),
         "input pair changed")
    version = "v2" if records is not None else "v1"
    return dict(format="happy-qdk-offline-cms-comparison-"+version, **source, **details, qpkgVersion=args.version,
                minimumQTS=args.minimum_qts, originalPairSHA256=args.receipt_sha256,
                signedPackagesSHA256=approved, rootDERSHA256=args.root_ca_der_sha256,
                signerDERSHA256=args.signer_der_sha256, cmsContentDigest="SHA-1", releaseApproved=False)


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            raise argparse.ArgumentError(self, "provide once")
        setattr(namespace, self.dest, values)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for option in ("pair", "signed-dir", "signer", "root-ca"):
        parser.add_argument("--"+option, action=Once, required=True, type=Path)
    for option in ("receipt-sha256", "revision", "tree", "version", "minimum-qts", "amd64-sha256",
                   "arm64-sha256", "amd64-signed-sha256", "arm64-signed-sha256", "root-ca-der-sha256",
                   "signer-der-sha256"):
        parser.add_argument("--"+option, action=Once, required=True)
    parser.add_argument("--review-dir", action=Once, type=Path)
    for target in ("x86_64", "arm_64"):
        parser.add_argument("--"+target+"-review-sha256", dest=target, action=Once)
    parser.add_argument("--expected-profile", choices=("ordinary", "local-actor"), action=Once,
                        help="requires both independently pinned project reviews and --review-dir")
    try:
        receipt = verify(parser.parse_args())
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"Offline pair refused ({type(exc).__name__}).\n")
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
