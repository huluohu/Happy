#!/usr/bin/env python3
"""Stage only original compile/inventory records from a GitHub-hosted Linux preview."""
import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import stat
import subprocess

HERE = Path(__file__).resolve().parent
NATIVE = runpy.run_path(str(HERE / "native-packages.py"))
NEED = NATIVE["require"]
ARCHES = ("amd64", "arm64")
# The product build records the console embed input beside its own evidence
# (native-packages.py console_record_path); the roster must carry it.
RECORDS = {f"{arch}-{kind}.json" for arch in ARCHES for kind in ("product", "helper", "inventory", "console")}
PIN = re.compile(r"[a-f0-9]{64}")
REV = re.compile(r"[a-f0-9]{40}")
PART = re.compile(r"[A-Za-z0-9_@+-][A-Za-z0-9._@+-]{0,255}")
RECORD_KEYS = {"format","kind","scope","sourceCommit","sourceTree","sourceDateEpoch","command","environment",
               "exit","path","sha256","size","goVersion","buildSettings"}
INVENTORY_KEYS = {"format","product","helper","payloadFiles","compatibilityFiles","sourceDateEpoch","predecessors"}
PROGRAM_KEYS = {"sourceCommit","sourceTree","path","sha256","goVersion","os","arch","isa","cgoEnabled",
                "verificationSHA256"}


def is_hash(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def reviewed_roster(root):
    def git(*args):
        return subprocess.check_output(["git","--no-replace-objects",*args], cwd=root,
                                       env={"PATH":"/usr/bin:/bin","LANG":"C"}, timeout=5)
    def tracked_names(path):
        raw = git("ls-tree","-rz","--name-only","HEAD","--",path)
        NEED(len(raw) <= 65536, "tracked license roster exceeds bound")
        return [PurePosixPath(n.decode("ascii")) for n in raw.split(b"\0") if n]
    brand = PurePosixPath("web/public/brand/licenses")
    prefix = PurePosixPath("docs/reference/licenses")
    licenses = {p.name for p in tracked_names(str(brand)) if p.parent == brand}
    licenses.update(p.name for p in tracked_names(str(prefix))
                    if p.parent == prefix and re.fullmatch(r"go-x-.*-LICENSE[.]md",p.name))
    ip = "web/public/licenses/ip2region-MIT.md"
    NEED(tracked_names(ip) == [PurePosixPath(ip)], "missing tracked ip2region license")
    licenses.update(("ip2region-MIT.md","Vue-MIT.txt"))
    index = NATIVE["RUNTIME_NOTICE_ROOT"]/"inventory.json"
    inv = NATIVE["parse_closed_json"](git("show","HEAD:"+str(index)))
    names = {name for module in inv["modules"].values() for name in module["files"]}
    tracked = {p.relative_to(index.parent).as_posix() for p in tracked_names(str(index.parent))}
    notices = names | {"inventory.json"}
    NEED(notices <= tracked, "runtime notice is not tracked")
    compiler = "go"+git("show","HEAD:.go-version").decode("ascii").strip()
    NEED(re.fullmatch(r"go1[.][0-9]{1,2}[.][0-9]{1,3}", compiler), "unknown expected toolchain")
    return licenses, notices, compiler


def owned_paths(producer, package, item, licenses, notices):
    name = item["path"]
    NEED(type(name) is str and len(name) <= 512 and all(PART.fullmatch(p) for p in name.split("/"))
         and is_hash(PIN,item["sha256"]) and type(item["size"]) is int and item["size"] > 0
         and type(item["mode"]) is int and item["mode"] == 0o644, "unknown payload metadata")
    local = {"README.md","THIRD_PARTY_NOTICES.md","docs/rollback.md","docs/local-identity.md",
             "docs/password-policy.md","core.cdx.json","web.cdx.json",NATIVE["MCP_CHECKER"],*NATIVE["OPERATOR_GUIDES"]}
    if name.startswith(NATIVE["RUNTIME_NOTICE_PREFIX"]):
        suffix = name.removeprefix(NATIVE["RUNTIME_NOTICE_PREFIX"])
        NEED(suffix in notices, "unknown retained notice")
        path = producer/NATIVE["RUNTIME_NOTICE_ROOT"]/suffix
    elif name in local or name.startswith("licenses/") and name.removeprefix("licenses/") in licenses:
        path = package/name
    elif name == "happy.service.in":
        path = producer/NATIVE["ADAPTER"]/"internal/native/assets/happy.service.in"
    elif name in NATIVE["NATIVE_OFFLINE_HELP"]:
        path = producer/name
    else:
        raise ValueError("unknown native payload route")
    NEED(item["sourcePath"] == str(path), "unexpected native payload origin")


def checked_settings(doc, arch):
    env = NATIVE["target_environment"]("linux", arch)
    target = {k:v for k,v in env.items() if k not in ("GOAMD64", "GOARM64") or k == ("GOAMD64" if arch=="amd64" else "GOARM64")}
    required = {**target,"vcs":"git","vcs.revision":doc["sourceCommit"],"vcs.modified":"false"}
    optional = {"-buildmode":{"exe"}, "-compiler":{"gc"}, "-trimpath":{"true"}, "-ldflags":{"-s -w", '"-s -w"'}}
    settings = doc["buildSettings"]
    NEED(type(settings) is dict and all(settings.get(k) == v for k,v in required.items())
         and all(k in required or (k == "vcs.time" and type(v) is str and
                    re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z",v))
                 or (k in optional and type(v) is str and v in optional[k]) for k,v in settings.items())
         and doc["environment"] == env, "unexpected release build metadata")


def stamp(s):
    return s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def stage(packages, version, output, producer, *, source=None):
    version, _ = NATIVE["package_request"]([version])
    NEED(producer.is_absolute() and packages.is_absolute() and packages.resolve(strict=True) == packages,
         "expected canonical preview input")
    parent = output.parent
    NEED(output.is_absolute() and parent.resolve(strict=True) == parent and output.name not in (".", "..")
         and not os.path.lexists(output) and not output.is_relative_to(packages), "expected a new external output")
    path = packages / "native-evidence" / ("happy-" + version)
    NEED(path.resolve(strict=True) == path and set(os.listdir(path)) == RECORDS, "unexpected native evidence roster")
    data = {}
    documents = {}
    for name in sorted(RECORDS):
        member = path / name
        before = member.lstat()
        NEED(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_uid == os.geteuid()
             and not before.st_mode & 0o022, "unsafe native evidence member")
        raw = NATIVE["read_build_metadata"](member)
        NEED(stamp(member.lstat()) == stamp(before), "native evidence replaced")
        doc = NATIVE["parse_closed_json"](raw)
        data[name], documents[name] = raw, doc
    licenses, notices, compiler = reviewed_roster(HERE.parent)
    web = set()
    for arch in ARCHES:
        inv = documents[f"{arch}-inventory.json"]
        NEED(set(inv) == INVENTORY_KEYS and inv["format"] == "happy-native-inventory-v1"
             and type(inv["payloadFiles"]) is list
             and all(set(item) == {"path","sourcePath","sha256","size","mode"} for item in inv["payloadFiles"]),
             "not ordinary fresh native evidence")
        package = producer/"bin/packages"/f"happy-{version}-linux-{arch}"
        NEED(type(inv["sourceDateEpoch"]) is int and inv["sourceDateEpoch"] >= 0
             and inv["compatibilityFiles"] == [] and inv["predecessors"] == [], "bad native inventory")
        for item in inv["payloadFiles"]:
            owned_paths(producer, package, item, licenses, notices)
        if source is not None:
            paths = [item["path"] for item in inv["payloadFiles"]]
            carried = {p for p in paths if p.startswith("licenses/")}
            expected = {"licenses/"+p for p in licenses} | {NATIVE["RUNTIME_NOTICE_PREFIX"]+p for p in notices}
            NEED(len(paths) == len(set(paths)) and carried == expected, "preview license roster differs from build")

        for kind in ("product", "helper"):
            name = f"{arch}-{kind}.json"
            doc, program = documents[name], inv[kind]
            expected_path = package/"happy" if kind == "product" else producer/"bin/native-helper"/f"happy-native-{version}-linux-{arch}"
            expected_keys = RECORD_KEYS | ({"webDistSHA256"} if kind == "product" else set())
            NEED(set(doc) == expected_keys and doc["path"] == str(expected_path)
                 and doc["format"] == ("happy-native-build-verification-v2" if "webDistSHA256" in expected_keys else "happy-native-build-verification-v1")
                 and ("webDistSHA256" not in expected_keys or is_hash(PIN,doc["webDistSHA256"]))
                 and all(is_hash(REV,doc[name]) for name in ("sourceCommit","sourceTree"))
                 and doc["goVersion"] == compiler
                 and type(doc["size"]) is int and 0 < doc["size"] <= 64 << 20
                 and program["os"] == "linux" and program["cgoEnabled"] is False
                 and program["isa"] == ("v1" if arch == "amd64" else "v8.0")
                 and set(program) == PROGRAM_KEYS and doc["kind"] == kind
                 and doc["scope"] == "compile-and-metadata-only" and type(doc["exit"]) is int and doc["exit"] == 0
                 and doc["environment"] == NATIVE["target_environment"]("linux", arch)
                 and doc["command"] == ["sh","scripts/go.sh","build","-trimpath","-buildvcs=true",
                      "-ldflags","-s -w","-o",doc["path"],"./"+NATIVE["PROGRAM_PATHS"][kind].split("/",2)[2]]
                 and (source is None or all(doc.get(key) == value for key, value in source.items()))
                 and program["arch"] == arch and doc["environment"]["GOARCH"] == arch
                 and doc["sourceDateEpoch"] == inv["sourceDateEpoch"]
                 and all(doc[key] == program[key] for key in ("sourceCommit","sourceTree","sha256","path","goVersion"))
                 and PIN.fullmatch(doc["sha256"]) and hashlib.sha256(data[name]).hexdigest() == program["verificationSHA256"],
                 "native compile evidence differs from inventory")
            checked_settings(doc, arch)
            if kind == "product":
                web.add(doc["webDistSHA256"])
    NEED(len(web) == 1, "Linux preview products differ in frontend input")
    NEED(set(os.listdir(path)) == RECORDS and all(NATIVE["read_build_metadata"](path/name) == raw
         for name, raw in data.items()), "native evidence changed")
    output.mkdir(mode=0o700)
    target = output / "native-evidence" / ("happy-" + version)
    target.mkdir(mode=0o700, parents=True)
    for name, raw in data.items():
        fd = os.open(target/name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(raw)
    NEED(set(os.listdir(target)) == RECORDS and all((target/name).read_bytes() == raw for name, raw in data.items()),
         "preview evidence readback differs")


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--version", required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    producer = Path("/home/runner/work/Happy/Happy")
    NEED(Path(os.environ.get("GITHUB_WORKSPACE", "")) == producer and HERE.parent == producer and
         os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted", "expected the exact GitHub-hosted Happy checkout")
    source = NATIVE["source_identity"](producer)
    NEED(source["sourceCommit"] == os.environ.get("GITHUB_SHA"), "preview source differs from triggering commit")
    stage(producer/"bin/packages", args.version, args.output, producer, source=source)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, KeyError, TypeError, AttributeError, RecursionError, subprocess.SubprocessError) as exc:
        # Name the refused check: the preview is the only place this staging
        # runs, and a bare refusal hid a broken preview for days.
        raise SystemExit(f"Linux preview evidence refused: {exc}")
