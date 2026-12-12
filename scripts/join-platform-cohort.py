#!/usr/bin/env python3
"""Join local producer receipts into a new unapproved candidate. No build, signing or installation."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile

check = runpy.run_path(str(Path(__file__).with_name("verify-platform-cohort.py")))
native = runpy.run_path(str(Path(__file__).with_name("native-packages.py")))
need = check["need"]
ARCHES = ("amd64", "arm64")


def read(path):
    need(path.is_absolute() and path.resolve(strict=True) == path and path.is_file(), "noncanonical receipt")
    with path.open("rb") as stream:
        data = stream.read((64 << 10)+1)
    need(0 < len(data) <= 64 << 10, "invalid receipt length")
    return data


def linux_rows(path, version):
    need(path.name in ("SHA256SUMS", "SHA256SUMS.linux"), "expected native package checksums")
    old, names = native["archive_names"](version, linux_only=path.name.endswith(".linux"))
    entries = {}
    for line in read(path).decode("ascii").splitlines():
        pin, _, name = line.partition("  ")
        need(check["H"].fullmatch(pin) and name not in entries, "invalid or repeated archive checksum")
        entries[name] = pin
    need(set(entries) == set(old+names), "wrong native package set or version")
    return [dict(platform="linux", architecture=a, path=str(path.with_name(n)), sha256=entries[n],
                 nativeInventorySHA256=check["sha"](check["linux_inventory"](path.with_name(n), a)))
            for a,n in zip(ARCHES, names)]


def nas_row(pair, platform, arch):
    package, stdout = pair
    result = check["obj"](read(stdout))
    pin = result["sha256"]
    row = dict(platform=platform, architecture=arch, path=str(package), sha256=pin)
    if platform == "dsm":
        expected = dict(status="unsigned-spk-assembled-and-read-back", installationVerified=False,
                        dsmCompatibilityVerified=False)
    else:
        expected = dict(status="unsigned-fresh-qpkg-read-back", installed=False, qdkVersion="2.5.4",
                        qdkArch={"amd64":"x86_64", "arm64":"arm_64"}[arch])
        row["qdkFormat"] = "native-fresh-v1"
    expected.update(sha256=pin, signed=False, runtimeVerified=False)
    need(result.keys() == expected.keys() and all(type(result[k]) is type(v) and result[k] == v
         for k,v in expected.items()), "unexpected "+platform+" producer receipt")
    return row


def dsm_rows(args, cohort):
    if args.dsm_pair:
        need(not args.dsm_amd64 and not args.dsm_arm64, "choose one DSM receipt source")
        doc = check["obj"](read(args.dsm_pair))
        need(set(doc) == {"source","tree","binaries","artifacts"}
             and all(doc[k] == cohort[k] for k in ("source","tree","binaries")),
             "DSM pair differs from cohort")
        rows = doc["artifacts"]
        need(len(rows) == 2 and {(r["platform"],r["architecture"]) for r in rows}
             == {("dsm",a) for a in ARCHES}, "incorrect DSM pair roles")
    else:
        need(args.dsm_amd64, "DSM amd64 or pair required")
        rows = [nas_row(getattr(args,"dsm_"+a), "dsm", a) for a in ARCHES if getattr(args,"dsm_"+a)]
    meta = runpy.run_path(str(Path(__file__).resolve().parents[1]/"packaging/native/synology/build-input-preflight.py"))
    versions = set()
    for row in rows:
        path = Path(row["path"])
        need(path.stat().st_size <= 384 << 20 and check["sha"](path) == row["sha256"], "DSM digest differs")
        with tarfile.open(path, "r:") as archive, check["select"](archive,"INFO",meta["MAX_INPUT"]) as stream:
            info = meta["decode_info"](stream.read())
        need(info["package"] == "Happy" and meta["PAYLOAD_MACHINE"].get(info["arch"])
             == {"amd64":62,"arm64":183}[row["architecture"]], "DSM INFO target differs")
        versions.add(info["version"])
    need(len(versions) == 1, "DSM package versions differ")
    return rows


def qnap_rows(args, cohort):
    if not args.qnap_pair:
        need(args.qnap_amd64 and args.qnap_arm64, "both QNAP packages or a pair required")
        return [nas_row(getattr(args, "qnap_"+a), "qnap", a) for a in ARCHES]
    need(not args.qnap_amd64 and not args.qnap_arm64, "choose one QNAP receipt source")
    doc = check["obj"](read(args.qnap_pair))
    need(set(doc) == {"source","tree","binaries","artifacts"}
         and all(doc[k] == cohort[k] for k in ("source","tree","binaries")),
         "QNAP pair differs from cohort")
    rows = doc["artifacts"]
    need(type(rows) is list and len(rows) == 2 and {r["architecture"] for r in rows} == set(ARCHES)
         and all(r["platform"] == "qnap" and r["qdkFormat"] == "native-fresh-pair-v1"
                 and Path(r["path"]).parent == args.qnap_pair.parent for r in rows),
         "incorrect QNAP pair roles or package directory")
    return rows


def join(args):
    out = args.output
    need(out.is_absolute() and out.parent.resolve(strict=True) == out.parent
         and not out.parent.stat().st_mode & 0o022, "private absolute destination required")
    rows = linux_rows(args.native_checksums, args.version)
    cohort = {}
    for platform in ("docker", "openwrt", "fnos"):
        path = getattr(args, platform)
        raw = read(path)
        doc = check["obj"](raw)
        if not cohort:
            cohort = {key:doc[key] for key in ("source", "tree", "binaries")}
            need(set(cohort["binaries"]) == set(ARCHES), "incomplete Docker pair")
        arches = ("amd64",) if platform == "fnos" else ARCHES
        need(doc["source"] == cohort["source"] and doc["tree"] == cohort["tree"]
             and doc["binaries"] == {a:cohort["binaries"][a] for a in arches},
             "mixed revisions, trees or binaries: "+platform)
        items = doc["artifacts"]
        need(len(items) == len(arches) and {(r["platform"], r["architecture"]) for r in items}
             == {(platform,a) for a in arches}, "incorrect producer roles: "+platform)
        if platform == "fnos":
            need(path == Path(items[0]["path"]).with_name("fnos.json"), "wrong fnOS sidecar")
            cohort["fnosReceiptSHA256"] = sha256(raw).hexdigest()
        else:
            need(set(doc) == {"source","tree","binaries","artifacts"}, "unsupported pair fields")
        if platform == "openwrt":
            need(len({(r["key"], r["key_sha256"]) for r in items}) == 1,
                 "OpenWrt pair must use one reviewed key")
        rows.extend(items)
    rows.extend(dsm_rows(args,cohort))
    rows.extend(qnap_rows(args, cohort))
    cohort["artifacts"] = sorted(rows, key=lambda r:(r["platform"],r["architecture"]))
    check["verify_candidate"](cohort, args.apk_root)
    data = (json.dumps(cohort, sort_keys=True, indent=2)+"\n").encode()
    need(len(data) <= 64 << 10, "cohort too large")
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        candidate = Path(tmp)/"draft"
        candidate.write_bytes(data)
        candidate.chmod(0o600)
        os.link(candidate, out, follow_symlinks=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
        epilog="Use canonical absolute paths and independently trusted APK tools. Review the draft and "
               "OpenWrt key separately before using verify-platform-cohort.py with an independent SHA-256.")
    parser.add_argument("--version", required=True, help="native Linux archive version")
    for name, help_text in (("native-checksums","SHA256SUMS or SHA256SUMS.linux"),
                            ("docker","docker-pair.json"),("openwrt","openwrt-pair.json"),
                            ("fnos","fnos.json next to the FPK"),("apk-root","reviewed APK verifier root"),
                            ("output","new unapproved JSON file")):
        parser.add_argument("--"+name, type=Path, required=True, help=help_text)
    parser.add_argument("--dsm-pair", type=Path, help="dsm-pair.json instead of separate DSM rows")
    parser.add_argument("--qnap-pair", type=Path, help="qnap-pair.json instead of separate QNAP rows")
    for name in ("dsm-amd64", "dsm-arm64", "qnap-amd64", "qnap-arm64"):
        parser.add_argument("--"+name, type=Path, nargs=2,
            metavar=("PACKAGE","STDOUT_JSON"), help="capture build-reviewed.py or build-qpkg.py stdout")
    try:
        join(parser.parse_args())
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError,
            EOFError, tarfile.TarError, subprocess.SubprocessError) as error:
        parser.exit(1, "REFUSED: "+str(error)+"\n")
    print("Candidate written for independent review only. No release or runtime approval.")
