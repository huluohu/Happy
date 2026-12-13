#!/usr/bin/env python3
"""Join local producer receipts into a new unapproved candidate. No build, signing or installation."""
import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile
import zlib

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
        # These two receipts have no common pair builder. Require control
        # and shared-payload checks here and again on the retained draft.
        row["qdkFormat"] = "native-fresh-singles-v1"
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
    # The common verifier reads INFO and the payload from the same pinned SPK.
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


def linux_build(version, commit, output):
    root = native["ROOT"]
    need(check["REV"].fullmatch(commit) and not output.is_relative_to(root),
         "provide one full reviewed commit and an output outside this checkout")
    need(not any(key in os.environ for key in ("GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE")),
         "run from an ordinary clean checkout without Git path overrides")
    native["package_request"](["--linux-only", version])
    source = native["source_identity"](root)
    need(source["sourceCommit"] == commit, "checkout differs from requested Linux build")
    sums = root/"bin/packages"/native["checksum_name"](True)
    rows = linux_rows(sums, version)
    cohort = dict(source=commit, tree=source["sourceTree"], binaries={})
    # scripts/go.sh pins the Go version. Allow metadata reads only with a
    # preinstalled toolchain, not an implicit toolchain fetch or a rebuild.
    offline = dict(GOPROXY="off", GONOPROXY="none", GOENV="off", GOFLAGS="", GOWORK="off", GOTELEMETRY="off")
    saved = {k: os.environ.get(k) for k in offline}
    try:
        os.environ.update(offline)
        for row in rows:
            arch = row["architecture"]
            inventory = check["linux_inventory"](Path(row["path"]), arch)
            record = native["closed_json"](inventory)
            need(check["sha"](inventory) == row["nativeInventorySHA256"], "Linux inventory changed")
            for kind in ("product","helper"):
                actual = native["verified_program"](root, version, arch, kind, source)
                need(actual == record[kind], "native build differs from packaged inventory")
                if kind == "product":
                    cohort["binaries"][arch] = actual["sha256"]
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    return rows, cohort, source


def join(args, *, before_publish=None):
    with ExitStack() as held:
        _join(args, held, before_publish=before_publish)


def _join(args, held, *, before_publish=None):
    out = args.output
    need(out.is_absolute() and out.parent.resolve(strict=True) == out.parent
         and not out.parent.stat().st_mode & 0o022, "private absolute destination required")
    commits = getattr(args, "from_linux_build", None)
    if commits is not None:
        need(len(commits) == 1 and args.native_checksums is None, "choose one reviewed Linux build")
        rows, cohort, source = linux_build(args.version, commits[0], out)
    else:
        rows = linux_rows(args.native_checksums, args.version)
        cohort = {}
    docker = check["docker_trust"](args)
    openwrt = check["openwrt_trust"](args, held)
    source_trust = check["docker_source_trust"](args)
    if source_trust is not None:
        need(not out.is_relative_to(source_trust[0]), "write outside Docker source reports")
    fnos_pin = getattr(args, "fnos_receipt_sha256", None)
    if fnos_pin is not None:
        need(out.parent != args.fnos.parent, "write the draft outside the received fnOS trio")
    for platform in ("docker", "openwrt", "fnos"):
        path = getattr(args, platform)
        if platform == "docker" and docker is not None:
            need(not out.parent.samefile(path.parent), "write outside the received Docker pair")
            local, identity, docker_initial = check["received_docker"](path, docker, cohort)
            cohort.update(identity, dockerHandoffSHA256=docker[0], dockerRepository=docker[1])
            rows.extend(local)
            continue
        if platform == "openwrt" and openwrt is not None:
            need(not out.parent.samefile(path.parent), "write outside the received APK pair")
            local, _, apk_initial = check["received_openwrt"](path, openwrt, cohort)
            rows.extend(local)
            cohort["openwrtHandoffSHA256"] = openwrt[0]
            if check["has_indexes"](openwrt):
                need(not out.is_relative_to(openwrt[3]["repositories"]), "write outside the APK repositories")
                cohort["openwrtAPKIndexSHA256"] = check["index_pins"](openwrt)
            elif len(openwrt) == 4:
                need(not out.is_relative_to(path.parent), "write outside the signed OpenWrt feeds")
                cohort["openwrtIPKHandoffSHA256"] = openwrt[3]["pair-sha256"]
            continue
        if platform == "fnos" and fnos_pin is not None:
            received, fnos_check = check["received_fnos"](path, fnos_pin, cohort, rows, held)
            rows.append(received)
            cohort["fnosHandoffSHA256"] = fnos_pin
            continue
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
    dsm_pin = getattr(args, "dsm_pair_sha256", None)
    if dsm_pin is None:
        rows.extend(dsm_rows(args,cohort))
    else:
        need(args.dsm_pair and not args.dsm_amd64 and not args.dsm_arm64
             and not out.parent.samefile(args.dsm_pair.parent), "use only the received DSM pair; write outside it")
        local, _, dsm_initial = check["received_dsm"](args.dsm_pair, dsm_pin, cohort)
        rows.extend(local)
        cohort["dsmHandoffSHA256"] = dsm_pin
    qnap_pin = getattr(args, "qnap_pair_sha256", None)
    if qnap_pin is None:
        rows.extend(qnap_rows(args, cohort))
    else:
        need(args.qnap_pair and not args.qnap_amd64 and not args.qnap_arm64
             and not out.parent.samefile(args.qnap_pair.parent), "use only the received QNAP pair; write outside it")
        local, _, initial = check["received_qnap"](args.qnap_pair, qnap_pin, cohort)
        rows.extend(local)
        cohort["qnapHandoffSHA256"] = qnap_pin
    cohort["artifacts"] = sorted(rows, key=lambda r:(r["platform"],r["architecture"]))
    pins = {}
    if docker is not None:
        pins["docker"] = docker
    if source_trust is not None:
        initial_reports = check["source_snapshot"](source_trust)
        cohort["dockerSourceEvidence"] = check["source_appendix"](source_trust, cohort)
        pins["source_trust"] = source_trust
    if openwrt is not None:
        pins["openwrt"] = openwrt
    if dsm_pin is not None:
        pins["dsm_pin"] = dsm_pin
    if qnap_pin is not None:
        pins["qnap_pin"] = qnap_pin
    if fnos_pin is not None:
        pins["fnos_pin"] = fnos_pin
    evidence = check["verify_candidate"](cohort, args.apk_root, **pins)
    if fnos_pin is not None:
        need(not out.parent.samefile(args.fnos.parent), "draft location aliases received directory")
    data = (json.dumps(cohort, sort_keys=True, indent=2)+"\n").encode()
    need(len(data) <= 64 << 10, "cohort too large")
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        candidate = Path(tmp)/"draft"
        candidate.write_bytes(data)
        candidate.chmod(0o600)
        if commits is not None:
            need(native["source_identity"](native["ROOT"]) == source, "source changed during cohort verification")
        if qnap_pin is not None:
            need(check["received_qnap"](args.qnap_pair, qnap_pin, cohort)[2] == initial,
                 "QNAP handoff changed before draft publication")
        if dsm_pin is not None:
            need(check["received_dsm"](args.dsm_pair, dsm_pin, cohort)[2] == dsm_initial,
                 "DSM handoff changed before draft publication")
        if openwrt is not None:
            need(check["received_openwrt"](args.openwrt, openwrt, cohort)[2] == apk_initial,
                 "OpenWrt handoff changed before draft publication")
        if docker is not None:
            need(check["received_docker"](args.docker, docker, cohort)[2] == docker_initial,
                 "Docker handoff changed before draft publication")
        if source_trust is not None:
            need(check["source_snapshot"](source_trust) == initial_reports,
                 "Docker source reports changed before publication")
        if fnos_pin is not None:
            fnos_check()
        if before_publish is not None:
            before_publish(evidence)
        if check["has_archives"](openwrt):
            need(check["received_openwrt"](args.openwrt, openwrt, cohort)[2] == apk_initial,
                 "OpenWrt archive or projected tools changed before publication")
        os.link(candidate, out, follow_symlinks=False)


def main(argv=None, *, before_publish=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
        epilog="Use canonical absolute paths and independently trusted APK tools. Review the draft and "
               "OpenWrt key separately before using verify-platform-cohort.py with an independent SHA-256.")
    parser.add_argument("--version", required=True, help="native Linux archive version")
    check["docker_options"](parser)
    check["openwrt_options"](parser)
    origin = parser.add_mutually_exclusive_group(required=True)
    origin.add_argument("--native-checksums", type=Path, help="offline SHA256SUMS or SHA256SUMS.linux")
    origin.add_argument("--from-linux-build", action="append", metavar="APPROVED_COMMIT",
                        help="use this clean checkout's package.sh --linux-only VERSION outputs and installed "
                             "Go metadata reader; supply the full independently reviewed commit, output outside checkout")
    for name, help_text in (("docker","docker-pair.json"),("openwrt","openwrt-pair.json"),
                            ("fnos","fnos.json next to the FPK"),("apk-root","reviewed APK verifier root"),
                            ("output","new unapproved JSON file")):
        parser.add_argument("--"+name, type=Path, required=True, help=help_text)
    parser.add_argument("--fnos-receipt-sha256", action=check["HandoffPin"],
                        help="for a received trio: supply the independently approved fnos.json digest "
                             "here and again to verify-platform-cohort.py; output outside the trio")
    parser.add_argument("--qnap-pair-sha256", action=check["HandoffPin"],
                        help="for a received QNAP pair, pin qnap-pair.json here and in verify-platform-cohort.py")
    parser.add_argument("--dsm-pair-sha256", action=check["HandoffPin"],
                        help="for two relocated original 0600 SPKs and dsm-pair.json alone in one private 0700 "
                             "directory, pin the receipt here and in verify-platform-cohort.py")
    parser.add_argument("--dsm-pair", type=Path, help="dsm-pair.json instead of separate DSM rows")
    parser.add_argument("--qnap-pair", type=Path, help="qnap-pair.json instead of separate QNAP rows")
    for name in ("dsm-amd64", "dsm-arm64", "qnap-amd64", "qnap-arm64"):
        parser.add_argument("--"+name, type=Path, nargs=2,
            metavar=("PACKAGE","STDOUT_JSON"), help="capture build-reviewed.py or build-qpkg.py stdout")
    try:
        join(parser.parse_args(argv), before_publish=before_publish)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError,
            EOFError, tarfile.TarError, zlib.error, subprocess.SubprocessError) as error:
        parser.exit(1, "REFUSED: "+str(error)+"\n")
    print("Candidate written for independent review only. No release or runtime approval.")


if __name__ == "__main__":
    main()
