#!/usr/bin/env python3
"""Reverify one separately pinned, fresh-only Linux ABI2 candidate. Never starts Happy."""
import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))  # verify-packages imports its sibling web_build_sbom
try:
    package = runpy.run_path(str(HERE/"verify-packages.py"))
finally:
    sys.path.pop(0)
build = package["build"]
require = build.require
archive_digest = package["native_archive_digest"]


def verify(version, arch, pin, *, https=False):
    build.package_request([version])
    require(arch in ("amd64", "arm64") and build.HASH.fullmatch(pin), "Invalid restart candidate or pin")
    profile = "happy-native-restart-https-v2" if https else "happy-native-restart-v2"
    candidate = build.ROOT/f"bin/packages/{profile}-{version}-linux-{arch}.tar.gz"
    require(archive_digest(candidate) == pin, "Restart candidate differs from the reviewed SHA-256")
    source = build.source_identity()
    # The opt-in producer reuses the exact binaries and operator payload of
    # the default build. Its temporary V2 inventory is never a new authority.
    retained = build.evidence_dir(build.ROOT, version)/(arch+"-inventory.json")
    inventory = build.inventory(build.ROOT, version, arch, source)
    require(inventory["format"] == "happy-native-inventory-v1" and
            inventory["predecessors"] == [] and inventory["compatibilityFiles"] == [] and
            build.closed_json(retained) == inventory, "Default native build evidence differs")
    selected = (build.https_restart_inventory(build.ROOT, source, inventory) if https else
                dict(inventory, format="happy-native-restart-inventory-v2"))
    data = build.json_bytes(selected)
    with tempfile.TemporaryDirectory(prefix="native-restart-v2-verify-") as tmp:
        path = Path(tmp)/"inventory.json"
        path.write_bytes(data)
        rebuilt = Path(tmp)/"bundle.tar.gz"
        # The trusted source bundler performs strict VerifyBundle. Never
        # unpack the supplied candidate, even if its outer hash was pinned.
        if https:
            build.build_bundle(path, source, rebuilt, restart_v2=True, https=True)
        else:
            build.build_bundle(path, source, rebuilt, restart_v2=True)
        require(archive_digest(rebuilt) == pin, "Restart candidate differs from the strict rebuild")
        with tarfile.open(rebuilt) as archive:
            members = archive.getmembers()
            require(len(members) <= 4096 and len({m.name for m in members}) == len(members)
                    and all(m.isfile() and not m.issparse() for m in members), "Invalid native member roster")
            manifest = archive.getmember("manifest.json")
            require(0 < manifest.size <= 256 << 10, "Invalid native manifest size")
            raw = archive.extractfile(manifest).read()
            doc = build.parse_closed_json(raw)
            expected = dict(format="happy-native-linux-v2", adapterABI=2, cliProfile="happy-native-restart-v2",
                            releaseId="candidate-v2-"+source["sourceCommit"], releaseSequence=1,
                            sourceCommit=source["sourceCommit"], sourceTree=source["sourceTree"],
                            os="linux", arch=arch, upgradeFrom=[], stateWriteCeiling=36,
                            stateReadSchemas=[*range(1,13), *range(16,29), *range(31,37)])
            if https:
                expected.update(format="happy-native-linux-https-v2", cliProfile=profile,
                                releaseId="candidate-https-v2-"+source["sourceCommit"])
                unit, = (f for f in selected["payloadFiles"] if f["path"] == "happy.service.in")
                member = archive.getmember("happy.service.in")
                require(member.mode == 0o644 and member.size == unit["size"] and
                        sha256(archive.extractfile(member).read()).hexdigest() == unit["sha256"],
                        "Reviewed HTTPS unit differs")
            require(all(build.json_bytes(doc[k]) == build.json_bytes(value) for k,value in expected.items()),
                    "Not a fresh-only ABI2 same-release restart profile")
            for kind, name in (("product", "happy"), ("helper", "happy-native")):
                member = archive.getmember(name)
                with archive.extractfile(member) as stream:
                    require(member.mode == 0o755 and 0 < member.size <= 512 << 20 and
                            file_digest(stream, "sha256").hexdigest() == inventory[kind]["sha256"],
                            "Native "+kind+" differs from the verified inventory")
    require(build.source_identity() == source and archive_digest(candidate) == pin,
            "Source or candidate changed during verification")
    return dict(status="fresh-only-restart-https-v2-rebuilt" if https else "fresh-only-restart-v2-rebuilt", architecture=arch, archiveSHA256=pin,
                manifestSHA256=sha256(raw).hexdigest(), source=source["sourceCommit"], tree=source["sourceTree"],
                happySHA256=inventory["product"]["sha256"], helperSHA256=inventory["helper"]["sha256"],
                runtimeVerified=False, upgradeAuthorized=False, release=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("version")
    parser.add_argument("architecture", choices=("amd64", "arm64"))
    parser.add_argument("--sha256", required=True, action="append", help="independently reviewed SHA-256 of this ABI2 archive")
    parser.add_argument("--https", action="store_true", help="require the separate loopback HTTPS profile")
    args = parser.parse_args()
    if len(args.sha256) != 1:
        parser.error("repeated --sha256")
    build.PRIVATE_METADATA = True
    try:
        print(json.dumps(verify(args.version, args.architecture, args.sha256[0], https=args.https), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, EOFError, RecursionError, tarfile.TarError,
            subprocess.CalledProcessError):
        parser.exit(1, "Restart verification refused: check the candidate pin, source and build evidence\n")
