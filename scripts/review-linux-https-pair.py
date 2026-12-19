#!/usr/bin/env python3
"""Read-only comparison of one retained desktop and HTTPS pair; never releases or installs."""
import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tarfile
import zlib

HERE = Path(__file__).resolve().parent
pair = runpy.run_path(str(HERE / "linux-https-pair.py"))
cohort = runpy.run_path(str(HERE / "verify-platform-cohort.py"))
require, build, downloads = pair["require"], pair["build"], pair["downloads"]
DOMAIN = b"Happy/Linux/https-restart-pair-review/v1\x00"


def canonical(doc):
    return (json.dumps(doc, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)
            + "\n").encode("ascii")


def verify_review(raw, key_hex, fingerprint, signature):
    # Same raw key, independent fingerprint and detached Ed25519 convention
    # as fnOS verify_publisher, but never reuse its domain or package role.
    require(all(re.fullmatch("[0-9a-f]{%d}" % size, value) for value, size in
                ((key_hex, 64), (fingerprint, 64), (signature, 128))), "Wrong reviewer inputs")
    key = bytes.fromhex(key_hex)
    require(sha256(key).hexdigest() == fingerprint, "Different reviewer")
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        raise ValueError("Ed25519 support required") from None
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(bytes.fromhex(signature), DOMAIN + sha256(raw).digest())
    except (UnsupportedAlgorithm, InvalidSignature):
        raise ValueError("Different review statement") from None


def inspect(path, source, arch, row, https, *, plain_restart=False):
    require(not (https and plain_restart), "Conflicting native restart profiles")
    # Byte readback complements, not replaces, strict Go rebuild at production.
    with tarfile.open(path, "r:gz") as archive:
        members = set()
        for i, member in enumerate(archive):
            require(i < 4096 and member.isfile() and not member.issparse() and not member.linkname
                    and member.name not in members and member.offset_data + member.size <= 2 << 30,
                    "Unexpected member")
            members.add(member.name)
        with cohort["select"](archive, "manifest.json", 256 << 10) as stream:
            raw = stream.read()
        doc = cohort["obj"](raw)
        expected = dict(format="happy-native-linux-v1", adapterABI=1, releaseSequence=1,
                        releaseId="candidate-" + source["sourceCommit"], cliProfile="happy-060bf561-v1",
                        sourceCommit=source["sourceCommit"], sourceTree=source["sourceTree"],
                        os="linux", arch=arch, cgoEnabled=False, isa="v1" if arch == "amd64" else "v8.0",
                        goVersion="go" + (build.ROOT / ".go-version").read_text().strip(),
                        stateReadSchemas=[*range(1, 13), *range(16, 20)], stateWriteCeiling=19,
                        files=doc["files"], upgradeFrom=[])
        if https or plain_restart:
            require(sha256(raw).hexdigest() == row["manifestSHA256"], "Different candidate manifest")
        if plain_restart:
            expected = cohort["plain_restart_manifest"](
                doc, (source["sourceCommit"], source["sourceTree"]), arch, expected["goVersion"])
        if https:
            expected.update(format="happy-native-linux-https-v2", adapterABI=2,
                            cliProfile="happy-native-restart-https-v2",
                            releaseId="candidate-https-v2-" + source["sourceCommit"],
                            stateReadSchemas=[*range(1, 13), *range(16, 29), *range(31, 37)],
                            stateWriteCeiling=36)
        require(canonical(doc) == canonical(expected), "Different native profile")
        result = cohort["linux_programs"](archive, doc, {"architecture": arch}, row["happySHA256"])
        require(result["helperSHA256"] == row["helperSHA256"], "Different native helper")
        files = {item["path"]: item for item in doc["files"]}
        require(len(files) == len(doc["files"]) and members == set(files) | {"manifest.json"},
                "Different native payload roster")
        for member in archive:
            if member.name in ("manifest.json", "happy", "happy-native"):
                continue
            with archive.extractfile(member) as stream:
                actual = dict(path=member.name, mode=0o644, size=member.size,
                              sha256=file_digest(stream, "sha256").hexdigest())
            require(member.mode == 0o644 and canonical(files[member.name]) == canonical(actual),
                    "Different native payload")
        unit = "happy-https.service.in" if https else "happy.service.in"
        template = build.ROOT / build.ADAPTER / "internal/native/assets" / unit
        require(files.pop("happy.service.in")["sha256"] == build.digest(template), "Different unit")
        return files


def inspect_restart_replacement(original, replacement, source, arch, old, new):
    """Compare a fresh-only Linux distribution archive with the retained ABI1 producer."""
    require(arch in pair["ARCHES"] and all(old[k] == new[k] for k in ("happySHA256", "helperSHA256")),
            "Different native source programs")
    def pinned():
        return (downloads["sha"](original) == old["archiveSHA256"] and
                downloads["sha"](replacement) == new["archiveSHA256"])
    require(pinned(), "Different native archive bytes")
    baseline = inspect(original, source, arch, old, False)
    restart = inspect(replacement, source, arch, new, False, plain_restart=True)
    require(baseline == restart and pinned(), "Plain restart may change only the manifest")
    return new["archiveSHA256"]


PLAIN_RESTART_RECEIPT = "linux-restart.json"


def plain_restart_inputs(identity, desktop, folder, original_handoff, *, receipt=False):
    names = {f"happy-native-{identity['version']}-linux-{a}.tar.gz" for a in pair["ARCHES"]}
    roster = downloads["roster"](folder, names | ({PLAIN_RESTART_RECEIPT} if receipt else set()))
    desktop_record = desktop / "desktop.json"
    base = downloads["record"](desktop_record)
    require(all(base[k] == v for k, v in identity.items()), "Different native restart source")
    downloads["match_receipt"](desktop, "desktop.json", base)
    downloads["linux_helper_review"](identity, base["files"], original_handoff)
    return roster, desktop_record, base


def record_plain_restart_pair(identity, desktop, folder, original_handoff):
    files, desktop_record, base = plain_restart_inputs(identity, desktop, folder, original_handoff)
    manifests = {}
    for row in original_handoff["artifacts"]:
        name = row["bundle"]
        with tarfile.open(folder / name, "r:gz") as archive:
            with cohort["select"](archive, "manifest.json", 256 << 10) as stream:
                manifests[name] = file_digest(stream, "sha256").hexdigest()
        old = dict(archiveSHA256=row["bundleSHA256"], happySHA256=base["products"][row["arch"]],
                   helperSHA256=row["helperSHA256"])
        inspect_restart_replacement(desktop / name, folder / name, identity, row["arch"], old,
                                    dict(old, archiveSHA256=files[name], manifestSHA256=manifests[name]))
    downloads["write"](folder / PLAIN_RESTART_RECEIPT, dict(
        **identity, format="happy-linux-plain-restart-v1", desktopSHA256=downloads["sha"](desktop_record),
        files=files, manifests=manifests))


def check_plain_restart_pair(identity, desktop, folder, original_handoff):
    roster, desktop_record, base = plain_restart_inputs(identity, desktop, folder, original_handoff, receipt=True)
    receipt_path = folder / PLAIN_RESTART_RECEIPT
    receipt_pin = roster.pop(PLAIN_RESTART_RECEIPT)
    doc = downloads["record"](receipt_path)
    desktop_pin = downloads["sha"](desktop_record)
    require(doc == dict(**identity, format="happy-linux-plain-restart-v1", desktopSHA256=desktop_pin,
                        files=roster, manifests=doc["manifests"]) and set(doc["manifests"]) == set(roster),
            "Different same-run Linux restart receipts")
    rows = []
    for row in original_handoff["artifacts"]:
        name, arch = row["bundle"], row["arch"]
        old = dict(archiveSHA256=row["bundleSHA256"], happySHA256=base["products"][arch],
                   helperSHA256=row["helperSHA256"])
        new = dict(old, archiveSHA256=roster[name], manifestSHA256=doc["manifests"][name])
        inspect_restart_replacement(desktop / name, folder / name, identity, arch, old, new)
        rows.append(dict(row, bundleSHA256=new["archiveSHA256"]))
    require(downloads["sha"](desktop_record) == desktop_pin and downloads["sha"](receipt_path) == receipt_pin,
            "Linux restart evidence changed during review")
    return roster, dict(original_handoff, artifacts=rows)


def statement(run_id, desktop_id, pair_id, pin, doc):
    require(all(re.fullmatch("[1-9][0-9]{0,19}", v) for v in (run_id, desktop_id, pair_id))
            and desktop_id != pair_id, "Expected run and distinct producer artifact IDs")
    return canonical(dict(format="happy-linux-https-review-v1", repository="huluohu/Happy",
                          runId=run_id, desktopArtifactId=desktop_id, pairArtifactId=pair_id,
                          pairReceiptSHA256=pin, pair=doc))


def observation(selection, run_id, desktop_id, pair_id, desktop, folder):
    source = pair["identity"](selection)
    tag = source["version"]
    path = desktop / "desktop.json"
    require(desktop.resolve() == desktop, "Wrong desktop directory")
    desktop_pin = downloads["sha"](path)
    base = downloads["record"](path)
    names = downloads["linux_names"](tag) | {"SHA256SUMS"}
    products, web = base["products"], base["webDistSHA256"]
    require(base == dict(**source, products=products, webDistSHA256=web, files=base["files"])
            and set(base["files"]) == names and set(products) == set(pair["ARCHES"])
            and len(set(products.values())) == 2 and all(build.HASH.fullmatch(v) for v in products.values())
            and build.HASH.fullmatch(web), "Different desktop source or products")
    downloads["match_receipt"](desktop, "desktop.json", base)
    receipt = folder / pair["RECEIPT"]
    # Observed hashes are comparison values only, never independent authority.
    pin = downloads["sha"](receipt)
    pair["check"](source, folder, pin)
    doc = downloads["record"](receipt)
    require(doc["webDistSHA256"] == web and doc["desktopSHA256"] == desktop_pin, "Different desktop")
    for arch, name in pair["names"](tag).items():
        row = doc["archives"][arch]
        require(row["happySHA256"] == products[arch], "Different Happy product")
        original = desktop / f"happy-native-{tag}-linux-{arch}.tar.gz"
        require(inspect(original, source, arch, row, False) == inspect(folder / name, source, arch, row, True),
                "Only the service unit may differ")
    pair["check"](source, folder, pin)
    downloads["match_receipt"](desktop, "desktop.json", base)
    require(downloads["sha"](path) == desktop_pin and source == pair["identity"](selection),
            "Changed desktop or checkout")
    return statement(run_id, desktop_id, pair_id, pin, doc)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    for operation in ("observe", "check"):
        cmd = commands.add_parser(operation)
        cmd.add_argument("selection", metavar="vX.Y.Z@COMMIT")
        for field in ("run_id", "desktop_id", "pair_id"):
            cmd.add_argument(field)
        cmd.add_argument("desktop", type=Path)
        cmd.add_argument("folder", type=Path)
        if operation == "check":
            cmd.add_argument("statement", type=Path)
            cmd.add_argument("key_hex")
            cmd.add_argument("fingerprint")
            cmd.add_argument("signature")
    args = parser.parse_args(argv)
    if args.operation == "check":
        downloads["regular"](args.statement, 64 << 10)
        raw = args.statement.read_bytes()
        verify_review(raw, args.key_hex, args.fingerprint, args.signature)
    observed = observation(args.selection, args.run_id, args.desktop_id, args.pair_id,
                           args.desktop.absolute(), args.folder.absolute())
    if args.operation == "observe":
        sys.stdout.buffer.write(observed)
        return
    require(raw == observed, "Different reviewed bytes or context")
    print(json.dumps(dict(status="offline-review-matched", statementSHA256=sha256(raw).hexdigest(),
                          reviewerSHA256=args.fingerprint, signedPackage=False, releaseAuthorized=False,
                          runtimeVerified=False), sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, TypeError, KeyError, OSError, EOFError, RecursionError, zlib.error,
            subprocess.CalledProcessError, tarfile.TarError):
        raise SystemExit("Linux HTTPS review refused; check the independent review, run and archives")
