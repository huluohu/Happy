#!/usr/bin/env python3
"""Cross-check one local Happy candidate cohort; supports fresh native and held QDK layouts. No installation."""
import argparse
from contextlib import ExitStack
from hashlib import file_digest, sha256
import io
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tarfile
import zlib

ROLES = {("docker", "amd64"), ("docker", "arm64"), ("linux", "amd64"), ("linux", "arm64"),
         ("openwrt", "amd64"), ("openwrt", "arm64"), ("dsm", "amd64"), ("qnap", "amd64"),
         ("qnap", "arm64"), ("fnos", "amd64")}
H = re.compile("[a-f0-9]{64}")
REV = re.compile("[a-f0-9]{40}")


def need(ok, error):
    if not ok:
        raise ValueError(error)


def unique(items):
    result = dict(items)
    need(len(result) == len(items), "duplicate JSON key")
    return result


def obj(raw):
    return json.loads(raw, object_pairs_hook=unique)


def sha(path):
    need(path.is_absolute() and path == path.resolve(strict=True) and path.is_file(), "not a canonical artifact file")
    with path.open("rb") as f:
        return file_digest(f, "sha256").hexdigest()


def select(tar, name, limit, *, docker_executable=False):
    hits = []
    for count, member in enumerate(tar, start=1):
        need(count <= 10000, "archive member count exceeds reviewed bound")
        if member.name == name:
            hits.append(member)
    need(len(hits) == 1 and hits[0].isreg() and not hits[0].issparse()
         and 0 < hits[0].size <= limit, "missing/nonregular/oversized member "+name)
    if docker_executable:
        # The portable layer must work for the image's non-root runtime
        # regardless of the loaded file ownership/group mapping.
        need(hits[0].mode & 0o111 == 0o111,
             "Docker Happy payload is not executable by the container user")
    return tar.extractfile(hits[0])


def metadata(tar, name):
    with select(tar, name, 1 << 20) as stream:
        return obj(stream.read())


def binary(tar, name, arch, wanted, *, docker_executable=False):
    with select(tar, name, 64 << 20, docker_executable=docker_executable) as f:
        head = f.read(20)
        need(head[:6] == b"\x7fELF\x02\x01"
             and int.from_bytes(head[18:20], "little") == {"amd64":62,"arm64":183}[arch],
             "wrong payload ELF architecture")
        f.seek(0)
        observed = file_digest(f, "sha256").hexdigest()
        need(observed == wanted, "different native Happy binary")
        return observed


def linux_inventory(path, arch):
    match = re.fullmatch(r"happy-native-([A-Za-z0-9._-]+)-linux-"+arch+r"\.tar\.gz", path.name)
    need(match is not None, "unexpected native package filename")
    inventory = path.parent/"native-evidence"/("happy-"+match[1])/(arch+"-inventory.json")
    need(0 < inventory.stat().st_size <= 16 << 20, "invalid native inventory size")
    return inventory


def linux_payload(outer, inventory, records):
    # Only the archive and pinned inventory travel together. Never open a
    # producer's sourcePath, which can belong to a different workstation.
    need(len(records) < 4096, "native payload exceeds member bound")
    expected = {}
    for field in ("payloadFiles", "compatibilityFiles"):
        items = inventory.get(field)
        need(isinstance(items, list) and len(items) <= len(records), "invalid native payload inventory")
        for item in items:
            need(isinstance(item, dict) and set(item) == {"path","sourcePath","sha256","size","mode"},
                 "invalid native payload inventory entry")
            name = item["path"]
            need(isinstance(name, str) and name not in expected and name not in ("happy", "happy-native")
                 and isinstance(item["sourcePath"], str) and item["sourcePath"]
                 and name.startswith("compatibility/") == (field == "compatibilityFiles")
                 and isinstance(item["sha256"], str) and H.fullmatch(item["sha256"])
                 and type(item["size"]) is int and item["size"] >= 0
                 and type(item["mode"]) is int and item["mode"] == 0o644,
                 "invalid native payload metadata")
            expected[name] = {k: item[k] for k in ("path", "sha256", "size", "mode")}
    need("happy.service.in" in expected and set(expected) == set(records) - {"happy", "happy-native"},
         "native payload roster differs")
    # Follow archive order for the compressed stream. Match the native bundle
    # size budget and hash the actual members, not only their manifest entries.
    for member in outer:
        need(member.offset_data + member.size <= 2 << 30, "native payload exceeds size bound")
        if member.name not in expected:
            continue
        entry = records[member.name]
        need(entry == expected[member.name] and type(entry["size"]) is int and type(entry["mode"]) is int
             and member.isreg() and not member.issparse() and not member.linkname
             and member.mode == entry["mode"] and member.size == entry["size"],
             "native payload manifest or member differs")
        with outer.extractfile(member) as stream:
            need(file_digest(stream, "sha256").hexdigest() == entry["sha256"], "native payload content differs")


def plain_restart_manifest(doc, source, arch, go_version):
    # Shared with the formal Release receiver. This is the loopback HTTP
    # build for fresh installation and same-release restart, not another
    # ABI2 profile or an archive with an upgrade relation.
    return dict(format="happy-native-linux-v2", adapterABI=2, releaseSequence=1,
                releaseId="candidate-v2-"+source[0], cliProfile="happy-native-restart-v2",
                sourceCommit=source[0], sourceTree=source[1], os="linux", arch=arch,
                cgoEnabled=False, isa="v1" if arch == "amd64" else "v8.0",
                goVersion=go_version,
                stateReadSchemas=[*range(1, 13), *range(16, 29), *range(31, 37)],
                stateWriteCeiling=36, files=doc["files"], upgradeFrom=[])


def linux_programs(outer, doc, row, wanted):
    arch = row["architecture"]
    binary(outer, "happy", arch, wanted)
    records = unique([(entry["path"], entry) for entry in doc["files"]])
    names = [member.name for member in outer]
    need(set(names) == set(records) | {"manifest.json"} and len(names) == len(records)+1
         and "manifest.json" not in records and all(part not in ("", ".", "..") for name in names
                                                     for part in name.split("/")), "invalid native member roster")
    helper = records.get("happy-native", {}).get("sha256")
    need(isinstance(helper, str) and H.fullmatch(helper) and helper != wanted, "missing or identical native helper")
    binary(outer, "happy-native", arch, helper)
    for name, pin in (("happy", wanted), ("happy-native", helper)):
        member = outer.getmember(name)
        need(member.mode == 0o755 and type(records[name]["size"]) is int and type(records[name]["mode"]) is int
             and records[name] == dict(path=name, size=member.size,
             mode=member.mode, sha256=pin), "native program manifest or permissions differ")
    result = {"helperSHA256":helper}
    if "nativeInventorySHA256" not in row:
        return result  # An older detached receipt can prove archive bytes only.
    # Inventory-backed cohorts use native-packages.py's ordinary ABI1 candidate.
    # A matching ELF does not bind the independently packaged installer identity.
    need(doc.get("format") == "happy-native-linux-v1"
         and type(doc.get("adapterABI")) is int and doc["adapterABI"] == 1
         and type(doc.get("releaseSequence")) is int and doc["releaseSequence"] == 1
         and doc.get("releaseId") == "candidate-"+doc["sourceCommit"],
         "native candidate release identity differs")
    native = runpy.run_path(str(Path(__file__).with_name("native-packages.py")))
    path = linux_inventory(Path(row["path"]), arch)

    def pinned(file, pin):
        need(H.fullmatch(pin) and file.is_absolute() and file.resolve(strict=True) == file and file.is_file(),
             "invalid native build evidence path")
        with file.open("rb") as stream:
            raw = stream.read((16 << 20)+1)
        need(0 < len(raw) <= 16 << 20 and sha256(raw).hexdigest() == pin, "native build evidence differs")
        return obj(raw)

    inventory = pinned(path, row["nativeInventorySHA256"])
    epoch = inventory["sourceDateEpoch"]
    need(inventory["format"] == "happy-native-inventory-v1" and type(epoch) is int and 0 <= epoch < 1 << 33,
         "invalid native inventory")
    target = native["target_environment"]("linux", arch)
    isa = "GOAMD64" if arch == "amd64" else "GOARM64"
    need(doc["os"] == "linux" and doc["isa"] == target[isa] and doc["cgoEnabled"] is False,
         "wrong native manifest target")
    for kind, name in (("product","happy"), ("helper","happy-native")):
        item = inventory[kind]
        build = pinned(path.with_name(arch+"-"+kind+".json"), item["verificationSHA256"])
        pin = native["build_web_pin"](build, kind)
        if kind == "product":
            web_pin = pin
        settings = build["buildSettings"]
        native["verify_native_build_tags"](settings)
        package = "./"+native["PROGRAM_PATHS"][kind].split("/",2)[2]
        command = build["command"]
        need(isinstance(command, list) and len(command) == 10 and all(isinstance(arg,str) and arg for arg in command)
             and command[:8] == ["sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=true", "-ldflags", "-s -w", "-o"]
             and command[-1] == package and Path(item["path"]).is_absolute()
             and (command[-2] == item["path"] or not Path(command[-2]).is_absolute()
                  and item["path"].endswith("/"+command[-2])), "native build command or role differs")
        need(all(item[key] == doc[key] for key in ("sourceCommit","sourceTree","goVersion","os","arch","isa"))
             and item["cgoEnabled"] is False and item["sha256"] == records[name]["sha256"]
             and build["kind"] == kind
             and build["scope"] == "compile-and-metadata-only" and type(build["exit"]) is int and build["exit"] == 0
             and all(build[key] == item[key] for key in ("path","sourceCommit","sourceTree","goVersion","sha256"))
             and type(build["size"]) is int and build["size"] == records[name]["size"]
             and type(build["sourceDateEpoch"]) is int and build["sourceDateEpoch"] == epoch
             and build["environment"] == target
             and all(settings[key] == target[key] for key in ("GOARCH","GOOS","CGO_ENABLED",isa))
             and settings["vcs"] == "git" and settings["vcs.modified"] == "false"
             and settings["vcs.revision"] == doc["sourceCommit"], "native "+kind+" build identity differs")
    linux_payload(outer, inventory, records)
    # Only these already-checked, architecture-independent values travel to
    # the pair comparison. Never resolve producer-side payload source paths.
    need(isinstance(doc["goVersion"], str) and doc["goVersion"].strip(), "missing native compiler")
    result["_linuxShared"] = (epoch, records["happy.service.in"]["sha256"], doc["goVersion"], web_pin)
    result["nativeInventorySHA256"] = row["nativeInventorySHA256"]
    return result


def apk(path, row, wanted, root):
    # The supplied OpenWrt tool root is authenticated separately. Check the
    # reviewed tool and loader bytes before invoking its read-only commands.
    need(sys.platform == "linux" and root is not None and root.is_dir()
         and root == root.resolve(strict=True) and not any(c in str(root) for c in ":\r\n")
         and sha(root/"usr/bin/apk") ==
         "80f43005c3f321669bcdc0997223c9e03a31df663eb838d9937bab51bdeaa5ac"
         and sha(root/"lib/libc.so") ==
         "2edc9c0799ce7c84f6df04ea4c4eaa149fab7d107f3333d6c4ba4528e95c1787", "unreviewed OpenWrt verifier")
    for link, name, digest in (
        ("usr/lib/libmbedcrypto.so.16", "usr/lib/libmbedcrypto.so.3.6.7",
         "87f9ae10d87fcfd05c3fe58b02879e214b6df83b06eb93c88d37e226c6af213f"),
        ("usr/lib/libz.so.1", "usr/lib/libz.so.1.3.1",
         "8bee26b23ad58457139c40cbc4403e4a0227da4e273d97a63ca06610e11079e3"),
        ("lib/libgcc_s.so.1", "lib/libgcc_s.so.1",
         "ccb765bb595832f7ace16d3c7c45875e5bb60ed94aeda458e275c3fcafe5facc"),
    ):
        need((root/link).resolve(strict=True) == root/name and sha(root/name) == digest,
             "unreviewed OpenWrt verifier dependency")
        if link.startswith("usr/lib/"):
            alternate = root/"lib"/Path(link).name
            need(not alternate.exists() and not alternate.is_symlink(), "unexpected earlier library candidate")
    key = Path(row["key"])
    need(H.fullmatch(row["key_sha256"]) and sha(key) == row["key_sha256"]
         and sorted(p.name for p in key.parent.iterdir() if p.suffix == ".pem" or p.suffix == ".pub")
             == [key.name], "OpenWrt trust directory must contain only the exact verified key")
    cmd = [str(root/"lib/libc.so"), "--library-path", f"{root}/lib:{root}/usr/lib",
           str(root/"usr/bin/apk"), "--network=no", "--cache=no", "--logfile=no"]
    env = {"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":"/nonexistent"}
    subprocess.run([*cmd,"--keys-dir",str(key.parent),"verify",str(path)], check=True,
                   timeout=15, capture_output=True, env=env)
    dump = subprocess.run([*cmd,"adbdump",str(path)],check=True,timeout=15,capture_output=True,env=env).stdout.decode()
    return verify_apk_dump(dump, row["architecture"], wanted)


def verify_apk_dump(dump, architecture, wanted):
    details = re.findall(r"(?m)^info:\n((?: +[^\n]*\n)+)", dump)
    need(len(details) == 1 and re.findall(r"(?m)^  name: (\S+)$", details[0]) == ["happy"],
         "OpenWrt package name differs")
    versions = re.findall(r"(?m)^  version:([^\n]*)$", details[0])
    # Match the signed producer's X.Y.Z-rN, including the package revision.
    number = r"(?:0|[1-9][0-9]{0,5})"
    need(len(versions) == 1 and re.fullmatch(rf" {number}\.{number}\.{number}-r{number}", versions[0]),
         "invalid OpenWrt package version")
    expected_arch = {"amd64": "x86_64", "arm64": "aarch64_generic"}[architecture]
    need(re.findall(r"(?m)^  arch: (\S+)$", details[0]) == [expected_arch],
         "OpenWrt architecture differs")
    dirs = re.split(r"(?m)^  - name: ", dump)
    target = [item for item in dirs if item.startswith("usr/sbin\n")]
    need(len(target) == 1, "OpenWrt Happy root missing")
    files = re.split(r"(?m)^      - name: ", target[0])
    happy = [item for item in files if item.startswith("happy\n")]
    need(len(happy) == 1 and re.findall(r"(?m)^        hash: ([a-f0-9]{64})$", happy[0]) == [wanted],
         "OpenWrt Happy binary identity differs")
    return versions[0].strip()


def qdk_native(path, arch, rev, tree, wanted, *, paired=False, received=None, include_binary_digest=False):
    # The whole artifact is independently pinned. Derive the payload span
    # from qbuild's header, never a caller-selected offset into the wrapper.
    # This checks native bytes, not installer behavior or release approval.
    with (path.open("rb") if received is None else io.BytesIO(received)) as stream:
        prefix = stream.read(64 << 10)
        lengths = re.search(rb"\nscript_len=([0-9]{1,5})\n", prefix)
        need(lengths is not None, "missing native QDK header")
        header_size = int(lengths[1])
        header = prefix[:header_size]
        cpu = {"amd64": b"x86_64", "arm64": b"aarch64"}[arch]
        need(len(header) == header_size and header.startswith(b"#!/bin/sh\n")
             and header.endswith(b"\nexit 1\n") and b"/bin/sh qinstall.sh " in header
             and re.findall(rb'expr match "\$cpu_arch" "([^"]+)"', header) == [cpu]
             and re.findall(rb"\nscript_len=([^\n]+)", header) == [lengths[1]],
             "unexpected native QDK header or CPU")
        sizes = re.findall(rb"\noffset=\$\(/usr/bin/expr \$(script_len|offset) \+ ([0-9]{1,10})\)", header)
        need([name for name, _ in sizes] == [b"script_len", b"offset"], "invalid native QDK offsets")
        control, data = (int(size) for _, size in sizes)
        need(0 < control <= 1 << 20 and control % 512 == 0 and 0 < data <= 140 << 20
             and header_size + control + data + 100 == (path.stat().st_size if received is None else len(received)), "invalid native QDK span")
        if paired:
            stream.seek(header_size)
            wrapper = stream.read(control)
        stream.seek(header_size + control)
        inflater = zlib.decompressobj(31)
        try:
            raw = inflater.decompress(stream.read(data), (132 << 20) + 1)
        except zlib.error as error:
            raise ValueError("invalid QDK compression") from error
        need(inflater.eof and not inflater.unused_data and len(raw) <= 132 << 20, "unexpected QDK payload end")
        footer = stream.read(101)
        need(re.fullmatch(rb" {40}[ 0-9]{10} {10}Happy {15}[0-9][0-9. ]{9}QNAPQPKG  ", footer),
             "invalid native QDK footer")
        version = footer[80:90].rstrip(b" ").decode("ascii")
        project = runpy.run_path(str(Path(__file__).resolve().parents[1]/"packaging/native/qnap/prepare-qdk-project.py"))
        need(re.fullmatch(project["VERSION"], version), "invalid native QPKG version")
        evidence = {"qpkgVersion": version}
        if paired:
            builder = runpy.run_path(str(Path(__file__).resolve().parents[1]/"packaging/native/qnap/build-qpkg.py"))
            try:
                controls = builder["read_controls"](wrapper)
            except zlib.error as error:
                raise ValueError("invalid native QDK control compression") from error
            minimum = re.search(rb'^QTS_MINI_VERSION="([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})"$',
                                controls["qpkg.cfg"], re.M)
            need(minimum is not None, "unexpected QDK configuration")
            expected_cfg = project["config_bytes"](dict(version=version, minimumQTS=minimum[1].decode("ascii")))
            evidence.update(minimumQTS=minimum[1].decode("ascii"),
                            routinesSHA256=sha256(controls["package_routines"]).hexdigest(),
                            installerSHA256=sha256(controls["qinstall.sh"]).hexdigest())
    dirs = {"./bin", "./share", "./share/happy"}
    base = dirs | {"./bin/happy", "./Happy.sh", "./share/source.json", "./share/happy/THIRD_PARTY_NOTICES.md"}
    actor = {"./Happy-local-actor.sh", "./bin/happy-qnap-owned-start"}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
        seen, end = set(), 0
        for member in tar:
            name = member.name
            mode = 0o755 if name in dirs or name.endswith(".sh") or name.startswith("./bin/") else 0o644
            need(name in base | actor and name not in seen and member.mode == mode
                 and not member.issparse() and not member.pax_headers and member.offset == end
                 and member.offset_data == end + 512 and
                 (member.isdir() and not member.size if name in dirs else member.isreg() and 0 < member.size <= 64 << 20),
                 "unexpected native QDK member")
            seen.add(name)
            end = member.offset_data + ((member.size + 511) // 512) * 512
        # Keep historical tails. pack_data's two EOF blocks can straddle a
        # record boundary, requiring one more block than a whole record.
        block, record = tarfile.BLOCKSIZE, tarfile.RECORDSIZE
        tail = len(raw)-end
        padded = 2*block + (-(end+2*block) % record)
        need(seen in (base, base | actor) and len(raw) % block == 0
             and (2*block <= tail <= record or tail == record+block == padded)
             and not any(raw[end:]), "incomplete native QDK roster or padding")
        need(metadata(tar, "./share/source.json") == {"revision": rev, "tree": tree, "sha256": wanted},
             "native QDK provenance differs")
        actual_binary = binary(tar, "./bin/happy", arch, wanted)
        if include_binary_digest:
            evidence["happySHA256"] = actual_binary
        if paired:
            for field, name, member in (("serviceSHA256","Happy.sh","./Happy.sh"),
                                        ("noticesSHA256","THIRD_PARTY_NOTICES.md","./share/happy/THIRD_PARTY_NOTICES.md")):
                with select(tar, member, project["LIMITS"][name]) as stream:
                    evidence[field] = file_digest(stream, "sha256").hexdigest()
        if actor <= seen:
            with select(tar, "./bin/happy-qnap-owned-start", 64 << 20) as stream:
                helper = stream.read()
            project["validate_elf"](helper, {"amd64":"x86_64", "arm64":"arm_64"}[arch])
            evidence["actorHelperSHA256"] = sha256(helper).hexdigest()
            need(evidence["actorHelperSHA256"] != wanted, "local actor helper must be distinct from Happy")
            with select(tar, "./Happy-local-actor.sh", project["LIMITS"]["Happy.sh"]) as stream:
                evidence["actorHookSHA256"] = file_digest(stream, "sha256").hexdigest()
        if paired:
            with select(tar, "./share/source.json", 1 << 20) as stream:
                marker = file_digest(stream, "sha256").hexdigest()
            common = ({"amd64":"x86_64", "arm64":"arm_64"}[arch], wanted, marker, evidence["serviceSHA256"])
            if actor <= seen:
                expected_cfg += project["actor_config"](*common, evidence["actorHookSHA256"], evidence["actorHelperSHA256"])
            elif b"happy_vendor_v1" in controls["qinstall.sh"] or controls["qpkg.cfg"] != expected_cfg:
                # A historical installer and its exact previous config remain readable.
                expected_cfg += project["vendor_config"](*common)
            need(controls["qpkg.cfg"] == expected_cfg, "unexpected QDK configuration")
    return evidence


def qdk_pair(proof):
    # Native packages may have different machine code, but the same release
    # must offer the same optional local actor and architecture-neutral hook.
    packages = [item for item in proof if item["platform"] == "qnap"]
    if any("qpkgVersion" in item for item in packages):
        shared = ("qpkgVersion","actorHookSHA256","minimumQTS","routinesSHA256",
                  "installerSHA256","serviceSHA256","noticesSHA256")
        need(len(packages) == 2 and len({tuple(item.get(k) for k in shared) for item in packages}) == 1,
             "native QPKG pair differs in version, shared inputs or local actor profile")


def qdk_held_shell(tar, arch, wanted):
    members = []
    end = 0
    for member in tar:
        need(len(members) < 2 and member.type == tarfile.REGTYPE and not member.issparse()
             and not member.pax_headers and member.offset == end and member.offset_data == end + 512
             and 0 < member.size <= 64 << 20, "invalid held QDK member layout")
        members.append(member.name)
        end = member.offset_data + ((member.size + 511) // 512) * 512
    need(set(members) == {"happy", "happy-held.sh"} and not tar.pax_headers,
         "held QDK payload must contain exactly happy and happy-held.sh")
    tar.fileobj.seek(end)
    padding = tar.fileobj.read(10241)
    need(1024 <= len(padding) <= 10240 and len(padding) % 512 == 0 and not any(padding),
         "invalid held QDK tar termination")
    with select(tar, "happy-held.sh", 102) as marker:
        need(sha256(marker.read()).hexdigest() ==
             "3246d9065d2fd4328e37333e5f3b1801413fc9182d884f1f5a7355e61a1827af",
             "unrecognized held QDK marker")
    # This format embeds no revision; use the separately authenticated
    # cohort receipt's source/tree -> exact native ELF digest mapping.
    binary(tar, "happy", arch, wanted)


def verify_docker_startup(config):
    # Docker-save OCI uses a lowercase outer "config"; its runtime keys
    # match Docker inspect Config's spelling, not lowercase aliases.
    need(isinstance(config, dict) and config.get("Entrypoint") == ["/usr/local/bin/happy"]
         and config.get("Cmd") == ["-data", "/var/lib/happy", "-listen", "127.0.0.1:16666",
                                   "-container-bind", "0.0.0.0:16666", "-password-policy",
                                   "/var/lib/happy/password-policy.json"]
         and config.get("User") == "10001:10001" and config.get("WorkingDir") == "/var/lib/happy"
         and config.get("StopSignal") == "SIGTERM",
         "Docker archive default startup differs")
    health = config.get("Healthcheck")
    need(isinstance(health, dict) and health.get("Test") == ["CMD", "/usr/local/bin/happy", "-healthcheck"],
         "Docker archive default health probe differs")


def docker_layer_chain(archive, layers, config_name, config_bytes, cfg, *, tags, arch, revision):
    rootfs = cfg.get("rootfs")
    diffs = rootfs.get("diff_ids") if isinstance(rootfs, dict) else None
    need(isinstance(diffs, list) and rootfs.get("type") == "layers" and len(diffs) == len(layers)
         and all(isinstance(item, str) and re.fullmatch(r"sha256:[a-f0-9]{64}", item) for item in diffs),
         "Docker rootfs diff ID or layer count differs")
    required = set(layers)
    need(not required & {"manifest.json", "index.json", "oci-layout", config_name},
         "Docker layer references image metadata")
    members = {}
    for count, member in enumerate(archive, start=1):
        need(count <= 10000, "archive member count exceeds reviewed bound")
        need(member.name not in members, "duplicate Docker archive member")
        members[member.name] = member

    def regular(name, role):
        member = members.get(name)
        need(member is not None and member.isreg() and not member.issparse() and member.size > 0,
             "missing or invalid " + role)
        return member

    def read_metadata(name, role):
        member = regular(name, role)
        need(member.size <= 1 << 20, "oversized " + role)
        with archive.extractfile(member) as stream:
            return stream.read(member.size)

    need(required <= members.keys() and members[layers[-1]].size <= 128 << 20,
         "missing or oversized Docker layer")

    # Docker save may carry two views. Verify the graph used by OCI
    # consumers as well as the legacy manifest, reusing the shared verifier.
    verifier = runpy.run_path(str(Path(__file__).with_name("verify-nas-image.py")))
    if {"oci-layout", "index.json"} & members.keys():
        verifier["verify_oci_view"](members, regular, read_metadata, "sha256:" + sha256(config_bytes).hexdigest(),
                                    config_name, layers, arch, tags, revision, distribution_tags=True)
    total = 0
    for name, diff in zip(layers, diffs):
        total = verifier["verify_layer"](archive, regular(name, "Docker layer"), diff, total)
    return members[layers[-1]]


def dsm_version(archive, arch):
    meta = runpy.run_path(str(Path(__file__).resolve().parents[1]/"packaging/native/synology/build-input-preflight.py"))
    with select(archive, "INFO", meta["MAX_INPUT"]) as stream:
        info = meta["decode_info"](stream.read())
    need(info["package"] == "Happy" and meta["PAYLOAD_MACHINE"].get(info["arch"])
         == {"amd64":62,"arm64":183}[arch], "DSM INFO target differs")
    return info["version"]


def artifact(row, rev, tree, wanted, apk_root, *, docker_source=None):
    platform, arch = row["platform"], row["architecture"]
    native_qnap = platform == "qnap" and row.get("qdkFormat") in ("native-fresh-v1", "native-fresh-pair-v1",
                                                                    "native-fresh-singles-v1")
    evidence = {}
    fields = {"platform", "architecture", "path", "sha256"}
    if platform == "linux" and "nativeInventorySHA256" in row:
        fields.add("nativeInventorySHA256")
    elif platform == "openwrt":
        fields |= {"key", "key_sha256"}
    elif native_qnap:
        fields.add("qdkFormat")
    elif platform == "qnap":
        fields |= {"dataOffset", "dataBytes", "payloadSHA256"}
        if "qdkFormat" in row:
            fields.add("qdkFormat")
            need(row["qdkFormat"] == "held-shell-v1", "unknown held QDK format")
    need(set(row) == fields, "invalid platform receipt fields")
    path = Path(row["path"])
    pinned = row["sha256"]
    need(H.fullmatch(pinned) and path.stat().st_size <= 384 << 20 and sha(path) == pinned,
         "artifact digest or size differs")
    if platform == "openwrt":
        evidence["apkVersion"] = apk(path, row, wanted, apk_root)
    elif native_qnap:
        evidence = qdk_native(path, arch, rev, tree, wanted, paired=row["qdkFormat"] != "native-fresh-v1")
    elif platform == "qnap":
        offset, size = row["dataOffset"], row["dataBytes"]
        need(type(offset) is int and type(size) is int and 0 < offset < 64 << 10
             and 0 < size <= 64 << 20 and offset + size <= path.stat().st_size, "invalid reviewed QDK payload span")
        held_shell = "qdkFormat" in row
        # This stock QDK wrapper ends with a 100-byte textual footer;
        # its identity is checked by the independently pinned whole SHA.
        need(not held_shell or offset + size + 100 == path.stat().st_size,
             "unexpected held QDK footer span")
        with path.open("rb") as f:
            f.seek(offset)
            content = f.read(size)
            if held_shell:
                footer = f.read(101)
                need(re.fullmatch(rb" {40}[0-9]{10} {10}[A-Za-z][A-Za-z0-9_. -]{19}"
                                  rb"[0-9][A-Za-z0-9_. -]{7}  QNAPQPKG  ", footer),
                     "invalid held QDK footer framing")
        need(sha256(content).hexdigest() == row["payloadSHA256"], "QDK data payload differs")
        with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as tar:
            if held_shell:
                qdk_held_shell(tar, arch, wanted)
            else:
                marker = metadata(tar, "HELD.json")
                need((marker["sourceRevision"], marker["binarySha256"], marker["qdkArch"]) ==
                     (rev, wanted, {"amd64":"x86_64","arm64":"arm_64"}[arch]), "QDK payload provenance differs")
                binary(tar, "happy", arch, wanted)
    else:
        with tarfile.open(path, "r:" if platform == "dsm" else "r:*") as outer:
            if platform == "linux":
                doc = metadata(outer, "manifest.json")
                need((doc["sourceCommit"],doc["sourceTree"],doc["arch"]) == (rev,tree,arch),
                     "Linux native source or platform differs")
                evidence = linux_programs(outer, doc, row, wanted)
            elif platform == "docker":
                rows = metadata(outer, "manifest.json")
                need(isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict),
                     "invalid Docker manifest: expected exactly one image object")
                record = rows[0]
                def name_ok(name):
                    return isinstance(name, str) and 0 < len(name) <= 512 and all(
                        re.fullmatch(r"[A-Za-z0-9_.-]+", part) and part not in (".", "..")
                        for part in name.split("/"))
                config, layers = record.get("Config"), record.get("Layers")
                need(name_ok(config) and isinstance(layers, list) and 0 < len(layers) <= 1024
                     and all(name_ok(name) for name in layers),
                     "invalid Docker manifest: missing or invalid Config/Layers")
                with select(outer, config, 1 << 20) as stream:
                    config_bytes = stream.read()
                cfg = obj(config_bytes)
                need((cfg["architecture"],cfg["os"],cfg["config"]["Labels"]["org.opencontainers.image.revision"])
                     == (arch,"linux",rev), "Docker archive source or architecture differs")
                verify_docker_startup(cfg["config"])
                if docker_source is not None:
                    need(cfg["config"]["Labels"].get("org.opencontainers.image.source") == docker_source,
                         "Docker repository label differs")
                    evidence["imageID"] = "sha256:" + sha256(config_bytes).hexdigest()
                top = docker_layer_chain(outer, layers, config, config_bytes, cfg,
                                         tags=record.get("RepoTags"), arch=arch, revision=rev)
                with outer.extractfile(top) as f, tarfile.open(fileobj=f) as tar:
                    binary(tar,"usr/local/bin/happy",arch,wanted,docker_executable=True)
            else:
                if platform == "dsm":
                    evidence["dsmVersion"] = dsm_version(outer, arch)
                name = "package.tgz" if platform == "dsm" else "app.tgz"
                with select(outer, name, 64 << 20) as f, tarfile.open(fileobj=f) as tar:
                    if platform == "dsm":
                        marker = metadata(tar,"share/source.json")
                        need((marker["revision"],marker["tree"],marker["sha256"]) == (rev,tree,wanted),
                             "DSM payload provenance differs")
                    binary(tar,"bin/happy",arch,wanted)
    need(sha(path) == pinned, "artifact changed during verification")
    return {"platform":platform,"architecture":arch,"artifactSHA256":pinned,"happySHA256":wanted,**evidence}


class HandoffPin(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace, self.dest, None) is not None or not H.fullmatch(value):
            parser.error("provide one independent lowercase SHA-256 for the handoff")
        setattr(namespace, self.dest, value)


def docker_source_options(parser):
    parser.add_argument("--docker-source-reports", type=Path, action="append", default=argparse.SUPPRESS,
                        help="optional v2 source reports (not image evidence): canonical absolute directory; "
                             "supply all four --docker-source-* options again on resume and verification; "
                             "requires trusted node and git in PATH and this clean checkout")
    parser.add_argument("--docker-source-revision", action="append", default=argparse.SUPPRESS,
                        help="independently approved full Git commit of both reports and native cohort")
    for arch in ("amd64","arm64"):
        parser.add_argument("--docker-source-"+arch+"-sha256", action=HandoffPin, default=argparse.SUPPRESS,
                            help="independent SHA-256 of the "+arch+" v2 report, not a binary or image hash")


def docker_source_trust(a):
    dirs = getattr(a,"docker_source_reports",None)
    revs = getattr(a,"docker_source_revision",None)
    amd = getattr(a,"docker_source_amd64_sha256",None)
    arm = getattr(a,"docker_source_arm64_sha256",None)
    if dirs is revs is amd is arm is None:
        return None
    need(dirs and len(dirs) == 1 and revs and len(revs) == 1 and REV.fullmatch(revs[0])
         and amd and arm and amd != arm and dirs[0].is_absolute()
         and dirs[0].resolve(strict=True) == dirs[0] and dirs[0].is_dir(),
         "supply one canonical source report pair, commit and both independent report pins")
    return dirs[0], revs[0], amd, arm


def source_snapshot(trust):
    # The Node verifier pins the actual bytes. Observe the five exact entries
    # across that check and up to the final synchronous publication boundary.
    import stat
    root = trust[0]
    def stamp(path, directory):
        item = path.lstat()
        need((stat.S_ISDIR(item.st_mode) if directory else
              stat.S_ISREG(item.st_mode) and item.st_nlink == 1 and 0 < item.st_size < 1 << 20)
             and path.resolve(strict=True) == path, "unexpected Docker source report layout")
        return (item.st_dev, item.st_ino, item.st_mode, item.st_nlink,
                item.st_size, item.st_mtime_ns, item.st_ctime_ns)
    entries = [(root,True)]
    for arch in ("amd64","arm64"):
        leg = root/("linux_"+arch)
        entries.extend(((leg,True),(leg/("linux-"+arch+".json"),False)))
    return tuple(stamp(path,directory) for path,directory in entries)


def _source_comparison(directory, revision, amd, arm):
    import os
    base = Path(__file__).resolve().parents[1]
    def read(cmd):
        return subprocess.check_output(cmd, cwd=base, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=120, env={"PATH":os.environ["PATH"], "GIT_NO_LAZY_FETCH":"1", "GIT_OPTIONAL_LOCKS":"0"})
    tree = read(["git","--no-replace-objects","-c","protocol.allow=never","rev-parse",
                 "--verify",revision+"^{tree}"]).decode("ascii").rstrip("\n")
    comparison = obj(read(["node",str(base/"scripts/docker-source-pair.cjs"),"verify",revision,
                           str(directory),amd,arm]))
    return tree, comparison


def source_appendix(trust, c):
    # The source-product build is independent of the native ELF embedded in
    # the Docker saves. Only Git identity is common, not necessarily ELF bytes.
    directory, rev, amd, arm = trust
    need(rev == c["source"], "Docker source revision differs from the cohort")
    tree, result = _source_comparison(directory, rev, amd, arm)
    reported = result["reportedHappySHA256"]
    selection = result["selectionSHA256"]
    need(tree == c["tree"] and REV.fullmatch(tree) and H.fullmatch(selection)
         and set(reported) == {"amd64","arm64"} and all(H.fullmatch(v) for v in reported.values())
         and reported["amd64"] != reported["arm64"]
         and result["imageVerified"] is False and result["builderAttested"] is False
         and result == dict(status="source-report-comparison-only", commit=rev, selectionSHA256=selection,
                            reportSHA256=dict(amd64=amd,arm64=arm), reportedHappySHA256=reported,
                            recipeIdentity="git-only", imageVerified=False, builderAttested=False),
         "Docker source comparison differs from the reviewed inputs")
    return result


def docker_options(parser):
    docker_source_options(parser)
    parser.add_argument("--docker-pair-sha256", action=HandoffPin,
                        help="independent docker-pair.json SHA-256; place only it and both untagged "
                             "happy-linux-ARCH.tar saves (0600) in a private 0700 directory")
    parser.add_argument("--docker-repository", action="append",
                        help="expected GitHub owner/repository, exact case; supply with the Docker pin at both steps")


def docker_trust(args):
    pin, repos = getattr(args, "docker_pair_sha256", None), getattr(args, "docker_repository", None)
    if pin is repos is None:
        return None
    need(pin and repos and len(repos) == 1, "provide the Docker pin and expected repository once")
    return pin, repos[0]


def received_docker(sidecar, trust, cohort):
    """Read fixed adjacent files only, never the recorded producer paths."""
    import os
    import stat

    pin, repo = trust
    root = sidecar.parent
    need(H.fullmatch(pin) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*", repo)
         and root.is_absolute() and sidecar.name == "docker-pair.json", "invalid Docker handoff")
    stamps = {}
    def observe(path, directory=False):
        info = path.lstat()
        need((stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
             and path.resolve(strict=True) == path and info.st_uid == os.geteuid()
             and stat.S_IMODE(info.st_mode) == (0o700 if directory else 0o600), "private Docker handoff required")
        stamps[path] = (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        return info.st_size

    observe(root, True)
    need(0 < observe(sidecar) <= 64 << 10, "unexpected Docker receipt size")
    with sidecar.open("rb") as stream:
        raw = stream.read((64 << 10)+1)
    need(len(raw) <= 64 << 10 and sha256(raw).hexdigest() == pin, "Docker pair digest differs")
    doc = obj(raw)
    identity = {key:doc[key] for key in ("source","tree","binaries")}
    need(set(doc) == set(identity) | {"artifacts"} and type(doc["artifacts"]) is list
         and len(doc["artifacts"]) == 2 and REV.fullmatch(doc["source"]) and REV.fullmatch(doc["tree"])
         and type(doc["binaries"]) is dict and set(doc["binaries"]) == {"amd64","arm64"}
         and all(H.fullmatch(v) for v in doc["binaries"].values())
         and (not cohort or all(cohort[k] == v for k,v in identity.items())),
         "mixed Docker source or binaries")
    rows, origins = [], set()
    for row, arch in zip(doc["artifacts"], ("amd64","arm64")):
        original = Path(row["path"])
        name = "happy-linux-"+arch+".tar"
        need(set(row) == {"platform","architecture","path","sha256"} and row["architecture"] == arch
             and row["platform"] == "docker" and H.fullmatch(row["sha256"]) and original.name == name
             and original.is_absolute() and ".." not in original.parts and str(original) == row["path"],
             "unexpected Docker release labels")
        origins.add(original.parent)
        local = root/name
        need(0 < observe(local) <= 384 << 20, "unexpected Docker save size")
        rows.append(dict(row,path=str(local)))
    need(len(origins) == 1 and set(root.iterdir()) == {sidecar, *(Path(r["path"]) for r in rows)},
         "unexpected Docker pair layout")
    return rows, identity, stamps


IPK_OPTIONS = ("pair-sha256", "key", "key-sha256", "amd64-host", "amd64-usign-sha256",
               "arm64-host", "arm64-usign-sha256")


class IPKPath(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if hasattr(namespace, self.dest):
            parser.error(option_string+" supplied twice")
        setattr(namespace, self.dest, value)


INDEX_OPTIONS = ("repositories", "key", "key-sha256", "amd64-host", "arm64-host",
                 "amd64-apk-sha256", "arm64-apk-sha256", "amd64-binary", "arm64-binary",
                 "amd64-sha256", "arm64-sha256")


class IndexArchives(dict):
    """Forward only the original approvals, never ephemeral ImageBuilder paths."""
    def __init__(self, selection, held):
        super().__init__(selection)
        need(held is not None, "archive verification scope required")
        self.held = held
        self.module = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                                         "packaging/native/openwrt-procd/build-native-apks.py"))
        self.hosts = {}
        self.pins = {arch:self.module["OFFICIAL"][arch][1] for arch in ("amd64","arm64")}

    def observe(self, observe, roots):
        for arch in self.pins:
            path = self[arch+"-imagebuilder"]
            need(path.is_absolute() and all(not path.is_relative_to(root) for root in roots)
                 and 0 < observe(path, external=True) <= 48 << 20,
                 "independent ImageBuilder archives required")
        if not self.hosts:
            # The original projector checks both fixed archive names and
            # SHA-256s before extracting any selected launcher or library.
            selection = dict(imagebuilder_release=self["imagebuilder-release"])
            for arch in self.pins:
                selection[arch+"_host"] = None
                selection[arch+"_imagebuilder"] = self[arch+"-imagebuilder"]
            self.module["_official_hosts"](selection, self.held)
            self.hosts = {arch:selection[arch+"_host"] for arch in self.pins}
        for host in self.hosts.values():
            observe(host, True, external=True)
            for sub in ("bin", "lib"):
                folder = host/sub
                observe(folder, True, external=True)
                for member in folder.iterdir():
                    observe(member, external=True)


def has_archives(trust):
    return trust is not None and len(trust) == 4 and isinstance(trust[3], IndexArchives)


def index_host(opts, arch):
    return opts.hosts[arch] if isinstance(opts, IndexArchives) else opts[arch+"-host"]


def has_indexes(trust):
    return len(trust) == 4 and "repositories" in trust[3]


def index_pins(trust):
    opts = trust[3]
    values = {k:opts[k+"-sha256"] for k in ("key", "amd64", "arm64")}
    if has_archives(trust):
        values.update({arch+"-imagebuilder":pin for arch,pin in opts.pins.items()})
        values.update({arch+"-apk":opts[arch+"-apk-sha256"] for arch in opts.pins})
    return values


def verify_indexes(sidecar, trust, cohort, version, stamps):
    """Only CLI approvals select the local verifier, index key, repositories and native files."""
    opts = trust[3]
    pair = opts.module if has_archives(trust) else runpy.run_path(str(
        Path(__file__).resolve().parents[1] / "packaging/native/openwrt-procd/build-native-apks.py"))
    need(received_openwrt(sidecar, trust, cohort)[2] == stamps, "OpenWrt inputs changed before verification")
    pin, key, key_pin = trust[:3]
    args = argparse.Namespace(
        pair=sidecar.parent, receipt_sha256=pin, revision=cohort["source"], tree=cohort["tree"],
        version=version, public_key=key, public_key_sha256=key_pin,
        repositories=opts["repositories"], index_public_key=opts["key"],
        index_public_key_sha256=opts["key-sha256"])
    for arch in ("amd64", "arm64"):
        setattr(args, arch+"_host", index_host(opts, arch))
        setattr(args, arch+"_binary", opts[arch+"-binary"])
        setattr(args, arch+"_sha256", cohort["binaries"][arch])
        setattr(args, arch+"_index_sha256", opts[arch+"-sha256"])
    result = pair["verify_indexes"](args)
    need(result == (pin, {"x86_64":opts["amd64-sha256"], "aarch64_generic":opts["arm64-sha256"]})
         and received_openwrt(sidecar, trust, cohort)[2] == stamps, "OpenWrt repositories differ")


def openwrt_options(parser):
    parser.add_argument("--openwrt-index-imagebuilder-release", choices=("25.12.6",), action=IPKPath,
                        default=argparse.SUPPRESS, help="use both official archives instead of index hosts; "
                        "Linux x86-64 and Python 3.14+ zstd required; retain both launcher pins and --apk-root")
    for arch in ("amd64","arm64"):
        parser.add_argument("--openwrt-index-"+arch+"-imagebuilder", type=Path, action=IPKPath,
                            default=argparse.SUPPRESS, help="original local 25.12.6 ImageBuilder archive")
    for name in INDEX_OPTIONS:
        option = {"action":HandoffPin} if name.endswith("sha256") else {"type":Path, "action":IPKPath}
        parser.add_argument("--openwrt-index-"+name, **option, default=argparse.SUPPRESS,
                            help="25.12 only: supply all index inputs with APK pins and no 24.10 subtree; "
                                 "ARCH-sha256 pins packages.adb; ARCH-apk-sha256 pins HOST/bin/apk")
    for name in IPK_OPTIONS:
        option = {"action":HandoffPin} if name.endswith("sha256") else {"type":Path,"action":IPKPath}
        parser.add_argument("--openwrt-ipk-"+name, **option, default=argparse.SUPPRESS,
                            help="24.10 dual feeds only: supply all seven independently reviewed inputs with APK pins")
    parser.add_argument("--openwrt-pair-sha256", action=HandoffPin,
                        help="digest of the received openwrt-pair.json; requires both OpenWrt key options")
    parser.add_argument("--openwrt-key", type=Path, action="append", help="one local independently reviewed APK key")
    parser.add_argument("--openwrt-key-sha256", action=HandoffPin, help="independent SHA-256 of that public key")


def openwrt_trust(args, held=None):
    pin, keys, digest = (getattr(args, name, None) for name in
                         ("openwrt_pair_sha256", "openwrt_key", "openwrt_key_sha256"))
    companion = {k:getattr(args, "openwrt_ipk_"+k.replace("-", "_"), None) for k in IPK_OPTIONS}
    indexes = {k:getattr(args, "openwrt_index_"+k.replace("-", "_"), None) for k in INDEX_OPTIONS}
    archives = {k:getattr(args,"openwrt_index_"+k.replace("-", "_"), None) for k in
                ("imagebuilder-release","amd64-imagebuilder","arm64-imagebuilder")}
    if any(archives.values()):
        need(archives["imagebuilder-release"] == "25.12.6" and all(archives.values())
             and indexes["amd64-host"] is indexes["arm64-host"] is None
             and archives["amd64-imagebuilder"] != archives["arm64-imagebuilder"],
             "supply both official archives instead of index hosts")
        del indexes["amd64-host"], indexes["arm64-host"]
        indexes.update(archives)
    if pin is keys is digest is None and not any(companion.values()) and not any(indexes.values()):
        return None
    need(pin and keys and len(keys) == 1 and digest, "provide all three OpenWrt handoff inputs once")
    if any(indexes.values()):
        # This verifier consumes the exact three-file 25.12 pair, not
        # the distinct archival handoff with an extra 24.10 subtree.
        need(not any(companion.values()) and all(indexes.values()) and indexes["key-sha256"] != digest and
             indexes["amd64-sha256"] != indexes["arm64-sha256"] and
             (all(archives.values()) or indexes["amd64-host"] != indexes["arm64-host"]),
             "require both independent 25.12 indexes without IPK options")
        if all(archives.values()):
            indexes = IndexArchives(indexes, held)
        return pin, keys[0], digest, indexes
    if not any(companion.values()):
        return pin, keys[0], digest
    need(all(companion.values()) and companion["key-sha256"] != digest and
         companion["amd64-host"] != companion["arm64-host"], "require independent dual IPK inputs")
    return pin, keys[0], digest, companion


def verify_ipks(sidecar, trust, cohort, version, stamps):
    """Run only the separately approved ImageBuilder tools. No receipt selects a program."""
    opts = trust[3]
    feed = sidecar.parent/"opkg-24.10"
    pair = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                              "packaging/native/openwrt-procd/build-native-ipks.py"))
    need(received_openwrt(sidecar, trust, cohort)[2] == stamps, "OpenWrt companion changed before verification")
    pin = opts["pair-sha256"]
    need(pair["verify"](pair=feed, receipt_sha256=pin, revision=cohort["source"], tree=cohort["tree"],
                        version=version, amd64_host=opts["amd64-host"], arm64_host=opts["arm64-host"],
                        amd64_sha256=cohort["binaries"]["amd64"], arm64_sha256=cohort["binaries"]["arm64"],
                        usign_pins={a:opts[a+"-usign-sha256"] for a in ("amd64", "arm64")},
                        public_key=opts["key"], public_key_sha256=opts["key-sha256"]) == pin,
         "signed IPK feeds differ")
    with (feed/"openwrt-ipk-pair.json").open("rb") as f:
        raw = f.read(8193)
    need(len(raw) <= 8192 and sha256(raw).hexdigest() == pin and
         received_openwrt(sidecar, trust, cohort)[2] == stamps, "OpenWrt companion changed")
    return obj(raw)["feeds"]


def received_openwrt(sidecar, trust, cohort):
    """Use producer paths only as labels, not as local artifact or key locations."""
    import os
    import stat

    pin, key, key_pin = trust[:3]
    root = sidecar.parent
    need(H.fullmatch(pin) and H.fullmatch(key_pin) and sidecar.name == "openwrt-pair.json"
         and root.is_absolute() and root.resolve(strict=True) == root and key.is_absolute()
         and key.parent != root and key.suffix in (".pub", ".pem"), "invalid OpenWrt handoff")
    stamps = {}
    def observe(path, directory=False, *, external=False):
        info = path.lstat()
        need(path.resolve(strict=True) == path and
             (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1),
             "noncanonical OpenWrt input")
        if not external and path not in (key, key.parent):
            need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == (0o700 if directory else 0o600),
                 "private OpenWrt handoff required")
        stamps[path] = (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        return info.st_size

    observe(root, True)
    observe(key.parent, True)
    need(0 < observe(key) <= 65536 and sha(key) == key_pin and
         [f for f in key.parent.iterdir() if f.suffix in (".pub", ".pem")] == [key], "APK key differs")
    need(0 < observe(sidecar) <= 32768, "unexpected OpenWrt receipt size")
    with sidecar.open("rb") as stream:
        raw = stream.read(32769)
    need(len(raw) <= 32768 and sha256(raw).hexdigest() == pin, "OpenWrt pair digest differs")
    doc = obj(raw)
    need(set(doc) == {"source", "tree", "binaries", "artifacts"} and
         all(doc[k] == cohort[k] for k in ("source", "tree", "binaries")) and
         type(doc["artifacts"]) is list and len(doc["artifacts"]) == 2, "mixed OpenWrt source or binaries")
    labels = (("amd64", "x86_64"), ("arm64", "aarch64_generic"))
    rows, origins, versions = [], set(), set()
    for row, (arch, cpu) in zip(doc["artifacts"], labels):
        path, original_key = Path(row["path"]), Path(row["key"])
        match = re.fullmatch(r"happy-([0-9]+\.[0-9]+\.[0-9]+-r[0-9]+)-"+cpu+r"\.apk", path.name)
        need(set(row) == {"platform","architecture","path","sha256","key","key_sha256"} and
             row["platform"] == "openwrt" and row["architecture"] == arch and H.fullmatch(row["sha256"])
             and row["key_sha256"] == key_pin and path.is_absolute() and original_key.is_absolute()
             and original_key.suffix in (".pub", ".pem") and ".." not in path.parts + original_key.parts
             and str(path) == row["path"] and str(original_key) == row["key"] and match,
             "unexpected OpenWrt release labels")
        origins.add((path.parent, original_key))
        versions.add(match[1])
        rows.append(dict(row, path=str(root/path.name), key=str(key)))
    need(len(origins) == len(versions) == 1, "mixed APK versions or origins")
    version = versions.pop()
    expected = {sidecar, *(Path(row["path"]) for row in rows)}
    if has_indexes(trust):
        opts = trust[3]
        repos = opts["repositories"]
        need(repos.is_absolute() and not repos.is_relative_to(root) and not root.is_relative_to(repos),
             "provide the dual repositories separately")
        observe(repos, True, external=True)
        index_key = opts["key"]
        need(index_key.is_absolute() and not index_key.is_relative_to(repos)
             and 0 < observe(index_key, external=True) <= 65536 and sha(index_key) == opts["key-sha256"],
             "independent repository key differs")
        if has_archives(trust):
            try:
                opts.observe(observe, (root, repos))
            except OSError:
                raise ValueError("Unable to read both approved archives and projected tools") from None
        for arch, cpu in labels:
            folder = repos/cpu
            observe(folder, True, external=True)
            observe(folder/"packages.adb", external=True)
            observe(folder/f"happy-{version}-{cpu}.apk", external=True)
            host = index_host(opts, arch)
            tool = host/"bin/apk"
            need(host.is_absolute() and all(not host.is_relative_to(p) and not p.is_relative_to(host)
                                           for p in (repos, root))
                 and 0 < observe(tool, external=True) <= 16 << 20 and sha(tool) == opts[arch+"-apk-sha256"],
                 "require separately reviewed 25.12 ImageBuilders and host apk digests")
            observe(opts[arch+"-binary"], external=True)
    elif len(trust) == 4:
        opts = trust[3]
        feed = root/"opkg-24.10"
        expected.add(feed)
        observe(feed, True)
        observe(feed/"openwrt-ipk-pair.json")
        for arch, cpu in labels:
            folder = feed/cpu
            observe(folder, True)
            for name in ("manifest.json", "Packages.gz", "Packages.sig", f"happy_{version}_{cpu}.ipk"):
                observe(folder/name)
            host = opts[arch+"-host"]
            tool = host/"bin/usign"
            need(host.is_absolute() and not host.is_relative_to(root) and not root.is_relative_to(host)
                 and 0 < observe(tool, external=True) <= 16 << 20 and sha(tool) == opts[arch+"-usign-sha256"],
                 "require a separate approved 24.10 ImageBuilder and usign digest")
        public = opts["key"]
        need(public.is_absolute() and not public.is_relative_to(root) and 0 < observe(public, external=True) <= 4096
             and sha(public) == opts["key-sha256"], "IPK public key differs")
    need(set(root.iterdir()) == expected, "unexpected APK pair layout")
    for row in rows:
        need(0 < observe(Path(row["path"])) <= 384 << 20, "unexpected APK size")
    return rows, version, stamps


def received_dsm(sidecar, pin, cohort, *, verify=False):
    """Resolve the original pair only by basename, inside one held private directory."""
    import os
    import stat

    native = runpy.run_path(str(Path(__file__).resolve().parents[1]/"packaging/native/synology/prepare-pair.py"))
    spk = native["builder"].spk
    stamp = spk.META.stamp
    root = sidecar.parent
    need(H.fullmatch(pin) and sidecar.name == "dsm-pair.json" and sidecar.is_absolute()
         and root.resolve(strict=True) == root, "expected canonical DSM handoff and independent digest")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        directory = os.fstat(fd)
        need(directory.st_uid == os.geteuid() and stat.S_IMODE(directory.st_mode) == 0o700,
             "use a private DSM handoff directory")

        def snapshot():
            names = os.listdir(fd)
            need(len(names) == 3 and sidecar.name in names, "expected only two SPKs and dsm-pair.json")
            states = {n:os.stat(n, dir_fd=fd, follow_symlinks=False) for n in names}
            need(all(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_uid == os.geteuid()
                     and stat.S_IMODE(s.st_mode) == 0o600 for s in states.values()), "private DSM files required")
            return {n:stamp(s) for n,s in states.items()}

        before = snapshot()
        raw, token = spk.META.read_bounded(fd, sidecar.name, mode=0o600)
        need(token == before[sidecar.name] and sha256(raw).hexdigest() == pin, "received DSM receipt differs")
        doc = obj(raw)
        need(set(doc) == {"source","tree","binaries","artifacts"}
             and all(doc[k] == cohort[k] for k in ("source","tree","binaries"))
             and type(doc["artifacts"]) is list and len(doc["artifacts"]) == 2, "DSM pair differs from cohort")
        rows, evidence, targets = [], [], {}
        for arch,row in zip(native["ARCHES"], doc["artifacts"]):
            name = Path(row["path"]).name
            target = name.rsplit("-", 1)[-1].removesuffix(".spk")
            need(set(row) == {"platform","architecture","path","sha256"} and row["platform"] == "dsm"
                 and row["architecture"] == arch and H.fullmatch(row["sha256"])
                 and name in before and name.endswith(".spk")
                 and spk.META.PAYLOAD_MACHINE.get(target) == spk.MACHINES[arch], "incorrect DSM handoff roles")
            targets[arch] = (target,)
            rows.append(dict(row, path=str(root/name)))
        if verify:
            # Reuse the generated-pair reader, not just the generic SPK INFO
            # check. It validates both ELF/source markers, lifecycle and version
            # using only the received names relative to this same descriptor.
            observed = {}
            version = native["read_previous"](argparse.Namespace(**targets), sidecar, pin, fd, observed)
            need(observed == before, "DSM members changed during readback")
            evidence = [dict(platform="dsm", architecture=r["architecture"], artifactSHA256=r["sha256"],
                             happySHA256=cohort["binaries"][r["architecture"]], dsmVersion=version) for r in rows]
        need(before == snapshot() and stamp(directory) == stamp(os.fstat(fd)) == stamp(root.lstat())
             and root.resolve(strict=True) == root, "mixed or changed DSM handoff")
        return rows, evidence, (stamp(directory), before)
    finally:
        os.close(fd)


def received_qnap(sidecar, pin, cohort, *, verify=False):
    """Rebase only a complete reviewed native pair. Producer paths are labels, never opened."""
    import os
    import stat

    project = runpy.run_path(str(Path(__file__).resolve().parents[1]/"packaging/native/qnap/prepare-qdk-project.py"))
    stamp, read = project["stamp"], project["read_regular"]
    root = sidecar.parent
    need(H.fullmatch(pin) and sidecar.name == "qnap-pair.json" and sidecar.is_absolute()
         and root.resolve(strict=True) == root, "expected canonical QNAP handoff and independent digest")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        directory = os.fstat(fd)
        need(directory.st_uid == os.geteuid() and stat.S_IMODE(directory.st_mode) == 0o700,
             "use a private QNAP handoff directory")
        names = os.listdir(fd)
        need(len(names) == 3 and sidecar.name in names, "expected only a QNAP pair and its receipt")

        def snapshot():
            return {n:stamp(os.stat(n, dir_fd=fd, follow_symlinks=False)) for n in names}

        before = snapshot()
        raw = read(sidecar.name, fd, 65536)
        need(sha256(raw).hexdigest() == pin, "received QNAP receipt digest differs")
        doc = obj(raw)
        need(set(doc) == {"source","tree","binaries","artifacts"}
             and all(doc[k] == cohort[k] for k in ("source","tree","binaries")), "QNAP pair differs from cohort")
        items = doc["artifacts"]
        targets = {"amd64":"x86_64", "arm64":"arm_64"}
        need(type(items) is list and len(items) == 2 and {r["architecture"] for r in items} == set(targets),
             "received QNAP architectures differ")
        rows, evidence, origins = [], [], set()
        for row in items:
            arch, path = row["architecture"], Path(row["path"])
            need(set(row) == {"platform","architecture","qdkFormat","path","sha256"}
                 and row["platform"] == "qnap" and row["qdkFormat"] == "native-fresh-pair-v1"
                 and H.fullmatch(row["sha256"]) and re.fullmatch(project["PATH"], row["path"])
                 and str(path) == row["path"] and ".." not in path.parts, "invalid QNAP pair row")
            match = re.fullmatch(r"Happy_([0-9.]{3,10})_" + targets[arch] + r"\.qpkg", path.name)
            need(match and path.name in names, "incorrect QNAP handoff name or architecture")
            origins.add((path.parent, match[1]))
            local = root/path.name
            rows.append(dict(row, path=str(local)))
            if verify:
                payload = read(path.name, fd, 142 << 20)
                need(sha256(payload).hexdigest() == row["sha256"], "received QNAP package digest differs")
                wanted = cohort["binaries"][arch]
                meta = qdk_native(local, arch, cohort["source"], cohort["tree"], wanted,
                                  paired=True, received=payload)
                del payload
                need(meta["qpkgVersion"] == match[1], "received QNAP package version differs")
                evidence.append(dict(platform="qnap", architecture=arch, artifactSHA256=row["sha256"],
                                     happySHA256=wanted, **meta))
        need(len(origins) == 1 and before == snapshot() and set(os.listdir(fd)) == set(names)
             and stamp(directory) == stamp(os.fstat(fd)) == stamp(root.lstat())
             and root.resolve(strict=True) == root, "mixed or changed QNAP handoff")
        return rows, evidence, (stamp(directory), before)
    finally:
        os.close(fd)


def fnos_tools():
    return runpy.run_path(str(Path(__file__).resolve().parents[1] / "packaging/native/fnos/verify-fpk.py"))


def received_fnos(sidecar, pin, cohort, rows, retain=None, *, signed=False):
    # Never follow the producer's original path. The three local files are
    # read together by the same held-directory verifier as the receiver CLI.
    need(sidecar.is_absolute() and sidecar.name == "fnos.json" and H.fullmatch(pin),
         "expected the received fnos.json and independent receipt digest")
    try:
        report = fnos_tools()["verify_received"](
            str(sidecar.parent), pin, include_native_archive=True, retain=retain, signed=signed)
        if retain is not None:
            report, before_publish = report
    except (zlib.error, OverflowError, RecursionError, EOFError, tarfile.TarError) as error:
        raise ValueError("invalid received fnOS archive") from error
    linux, = [row for row in rows if (row["platform"], row["architecture"]) == ("linux", "amd64")]
    need(report["signed"] is signed and report["receiptSHA256"] == pin
         and report["source"] == cohort["source"] and report["tree"] == cohort["tree"]
         and report["happySHA256"] == cohort["binaries"]["amd64"]
         and report["nativeArchiveSHA256"] == linux["sha256"], "fnOS handoff differs from cohort")
    row = dict(platform="fnos", architecture="amd64", path=str(sidecar.with_name(report["filename"])),
               sha256=report["sha256"])
    return row if retain is None else (row, before_publish)


def fnos_signed_receipt(cohort):
    package = Path({(row["platform"], row["architecture"]): row for row in cohort["artifacts"]}["fnos", "amd64"]["path"])
    return obj(package.with_name("fnos.json").read_bytes()).get("signed") is True


def verify_fnos_receipt(cohort, pin, *, signed=False):
    """Bind the optional reviewed fnOS build record to this exact Linux archive."""
    rows = {(row["platform"], row["architecture"]): row for row in cohort["artifacts"]}
    linux = rows["linux", "amd64"]
    fpk = rows["fnos", "amd64"]
    package = Path(fpk["path"])

    def read(name, expected, limit):
        path = package.with_name(name)
        need(H.fullmatch(expected) and path.is_absolute() and path == path.resolve(strict=True)
             and path.is_file(), "invalid fnOS producer sidecar")
        with path.open("rb") as f:
            raw = f.read(limit+1)
        need(0 < len(raw) <= limit and sha256(raw).hexdigest() == expected, "fnOS sidecar digest differs")
        return obj(raw)

    receipt = read("fnos.json", pin, 64 << 10)
    builder = runpy.run_path(str(Path(__file__).resolve().parents[1]/"packaging/native/fnos/build-fpk.py"))
    keys = {"source", "tree", "binaries", "artifacts", "fnpackSHA256", "lockSHA256",
            "nativeArchiveSHA256", "version", "signed"} | ({"certificateSHA256"} if signed else set())
    need(set(receipt) == keys
         and receipt["source"] == cohort["source"] and receipt["tree"] == cohort["tree"]
         and receipt["binaries"] == {"amd64": cohort["binaries"]["amd64"]}
         and receipt["artifacts"] == [fpk] and receipt["signed"] is signed
         and (not signed or receipt["certificateSHA256"]
              == builder["certificate_digest"](builder["read_certificate"]()))
         and receipt["fnpackSHA256"] == builder["FNPACK"]
         and receipt["nativeArchiveSHA256"] == linux["sha256"], "fnOS producer or native archive differs")
    lock = read("Happy.lock.json", receipt["lockSHA256"], 4 << 20)
    need(set(lock) == {"format", "sourceCommit", "sourceTree", "archiveSHA256", "version", "members"}
         and lock["format"] == "happy-fnos-project-v1" and lock["version"] == receipt["version"]
         and lock["archiveSHA256"] == linux["sha256"], "fnOS project lock differs")
    builder["match"](lock, {"sourceCommit": cohort["source"], "sourceTree": cohort["tree"]},
                     {"sha256": cohort["binaries"]["amd64"]})
    need(builder["verify"](package, lock) == fpk["sha256"], "fnOS package differs from build receipt")


def verify_candidate(c, apk_root, *, fnos_pin=None, qnap_pin=None, dsm_pin=None, openwrt=None, docker=None,
                     source_trust=None, fnos_publisher=None):
    if fnos_publisher is not None:
        need(fnos_pin is not None and len(fnos_publisher) == 3 and all(fnos_publisher),
             "require the received fnOS receipt pin and all three Happy publisher inputs")
    fields = {"source","tree","binaries","artifacts"}
    if source_trust is not None:
        fields.add("dockerSourceEvidence")
    if docker is not None:
        need(c.get("dockerHandoffSHA256") == docker[0] and c.get("dockerRepository") == docker[1],
             "received Docker pin or repository differs")
        fields.update(("dockerHandoffSHA256", "dockerRepository"))
    if openwrt is not None:
        need(c.get("openwrtHandoffSHA256") == openwrt[0], "received OpenWrt pin differs")
        fields.add("openwrtHandoffSHA256")
        if has_indexes(openwrt):
            need(c.get("openwrtAPKIndexSHA256") == index_pins(openwrt), "APK repository pins differ")
            fields.add("openwrtAPKIndexSHA256")
        elif len(openwrt) == 4:
            need(c.get("openwrtIPKHandoffSHA256") == openwrt[3]["pair-sha256"], "IPK handoff pin differs")
            fields.add("openwrtIPKHandoffSHA256")
    if dsm_pin is not None:
        need(H.fullmatch(dsm_pin) and c.get("dsmHandoffSHA256") == dsm_pin, "received DSM receipt pin differs")
        fields.add("dsmHandoffSHA256")
    if qnap_pin is not None:
        need(H.fullmatch(qnap_pin) and c.get("qnapHandoffSHA256") == qnap_pin, "received QNAP receipt pin differs")
        fields.add("qnapHandoffSHA256")
    if fnos_pin is not None:
        need(set(c) == fields | {"fnosHandoffSHA256"} and H.fullmatch(fnos_pin)
             and c["fnosHandoffSHA256"] == fnos_pin, "received fnOS receipt pin differs")
    else:
        need(set(c) in (fields, fields | {"fnosReceiptSHA256"}), "invalid cohort or missing handoff pin")
    need(REV.fullmatch(c["source"])
         and REV.fullmatch(c["tree"]), "invalid source pins")
    need(set(c["binaries"]) == {"amd64","arm64"} and all(H.fullmatch(x) for x in c["binaries"].values()),
         "wrong native binary pins")
    if source_trust is not None:
        initial_reports = source_snapshot(source_trust)
        need(json.dumps(c["dockerSourceEvidence"],sort_keys=True) ==
             json.dumps(source_appendix(source_trust,c),sort_keys=True), "Docker source evidence changed")
    rows=c["artifacts"]
    roles = {(r["platform"],r["architecture"]) for r in rows}
    need(len(rows) == len(roles) and roles in (ROLES, ROLES | {("dsm","arm64")}),
         "incomplete, duplicate, or unsupported platform cohort")
    if openwrt is not None:
        packages = [r for r in rows if r["platform"] == "openwrt"]
        apk_receipt = Path(packages[0]["path"]).with_name("openwrt-pair.json")
        local, apk_version, apk_snapshot = received_openwrt(apk_receipt, openwrt, c)
        need({r["architecture"]:r for r in packages} == {r["architecture"]:r for r in local},
             "OpenWrt candidate differs from received pair")
    if docker is not None:
        saves = [r for r in rows if r["platform"] == "docker"]
        receipt = Path(saves[0]["path"]).with_name("docker-pair.json")
        local, _, snapshot = received_docker(receipt, docker, c)
        need({r["architecture"]:r for r in saves} == {r["architecture"]:r for r in local},
             "Docker candidate differs from received pair")
    proof = [artifact(r, c["source"], c["tree"], c["binaries"][r["architecture"]], apk_root)
             for r in rows if (fnos_pin is None or r["platform"] != "fnos")
             and (qnap_pin is None or r["platform"] != "qnap")
             and (dsm_pin is None or r["platform"] != "dsm")
             and (docker is None or r["platform"] != "docker")]
    if dsm_pin is not None:
        packages = [r for r in rows if r["platform"] == "dsm"]
        sidecar = Path(packages[0]["path"]).with_name("dsm-pair.json")
        actual, evidence, _ = received_dsm(sidecar, dsm_pin, c, verify=True)
        need({r["architecture"]:r for r in packages} == {r["architecture"]:r for r in actual},
             "DSM candidate rows differ from received pair")
        proof.extend(evidence)
    if qnap_pin is not None:
        packages = [r for r in rows if r["platform"] == "qnap"]
        sidecar = Path(packages[0]["path"]).with_name("qnap-pair.json")
        actual, evidence, _ = received_qnap(sidecar, qnap_pin, c, verify=True)
        need({r["architecture"]:r for r in packages} == {r["architecture"]:r for r in actual},
             "QNAP candidate rows differ from received pair")
        proof.extend(evidence)
    # Compare verified package metadata, never a filename or caller-supplied version.
    versions = [item.pop("apkVersion", None) for item in proof if item["platform"] == "openwrt"]
    need(len(versions) == 2 and all(versions) and versions[0] == versions[1], "OpenWrt package versions differ")
    if openwrt is not None:
        need(versions[0] == apk_version, "signed APK version differs from received names")
        if has_indexes(openwrt):
            verify_indexes(apk_receipt, openwrt, c, apk_version, apk_snapshot)
            for item in proof:
                if item["platform"] == "openwrt":
                    item["indexSHA256"] = index_pins(openwrt)[item["architecture"]]
        elif len(openwrt) == 4:
            feeds = verify_ipks(apk_receipt, openwrt, c, apk_version, apk_snapshot)
            for item in proof:
                if item["platform"] == "openwrt":
                    item["ipkArtifactSHA256"] = feeds[item["architecture"]]["packageSha256"]
    dsm_versions = {item.pop("dsmVersion") for item in proof if item["platform"] == "dsm"}
    need(len(dsm_versions) == 1, "DSM package versions differ")
    # Individual producer receipts cannot inherit a pair's build-time
    # checks. Both must supply the full verified set; absent fields are not
    # evidence of equality. Keep the historical detached format distinct.
    singles = sum(r["platform"] == "qnap" and r.get("qdkFormat") == "native-fresh-singles-v1" for r in rows)
    if singles:
        required = ("minimumQTS", "routinesSHA256", "installerSHA256", "serviceSHA256", "noticesSHA256")
        packages = [p for p in proof if p["platform"] == "qnap"]
        need(singles == len(packages) == 2 and all(p.get(k) for p in packages for k in required),
             "incomplete independent native QPKG pair")
    qdk_pair(proof)
    inventories = {"nativeInventorySHA256" in r for r in rows if r["platform"] == "linux"}
    need(len(inventories) == 1, "incomplete Linux inventory pair")
    if True in inventories:
        shared = [p.pop("_linuxShared") for p in proof if p["platform"] == "linux"]
        need(len(shared) == 2 and shared[0] == shared[1],
             "Linux native pair differs in source epoch, service template, compiler or web input evidence")
    if docker is not None:
        need(True in inventories, "received Docker saves require Linux inventory evidence")
        # Reuse both the read-only pre-load checks and the builder's epoch bound.
        inspect = runpy.run_path(str(Path(__file__).with_name("pin-docker-native.py")))["verified_pair"]
        # The reader always verifies both architectures. The selector only chooses its return value.
        inspect(argparse.Namespace(pair=receipt, pair_sha256=docker[0], revision=c["source"],
                                   repository=docker[1], arch="amd64"), before_load=True)
        verify_member = runpy.run_path(str(Path(__file__).with_name("build-docker-native.py")))["verify_pair_member"]
        for row in saves:
            verify_member(row, "https://github.com/"+docker[1], shared[0][0])
            arch = row["architecture"]
            proof.append(dict(platform="docker", architecture=arch, artifactSHA256=row["sha256"],
                              happySHA256=c["binaries"][arch]))
    with ExitStack() as held:
        if fnos_pin is not None:
            index, = [i for i, r in enumerate(rows) if r["platform"] == "fnos"]
            fpk = rows[index]
            sidecar = Path(fpk["path"]).with_name("fnos.json")
            # The receipt says whether this cohort carries a signed package; the
            # held reader then holds it to exactly that form.
            signed = obj(sidecar.read_bytes()).get("signed") is True
            publisher = {}
            if fnos_publisher is None:
                received = received_fnos(sidecar, fnos_pin, c, rows, signed=signed)
            else:
                received, unchanged = received_fnos(sidecar, fnos_pin, c, rows, retain=held, signed=signed)
                signer = fnos_tools()["verify_publisher"](fnos_pin, *fnos_publisher)
                need(signer and signer == fnos_publisher[1], "Happy receipt publisher not verified")
                publisher = dict(happyReceiptSignerSHA256=signer, happyReceiptSHA256=fnos_pin, signed=False)
            need(fpk == received, "fnOS candidate row differs from received package")
            # The held reader checked the nested binary, architecture, controls,
            # lock and artifact. Do not reopen a mutable input path.
            proof.insert(index, dict(platform="fnos", architecture="amd64", artifactSHA256=received["sha256"],
                                     happySHA256=c["binaries"]["amd64"], **publisher))
        elif "fnosReceiptSHA256" in c:
            verify_fnos_receipt(c, c["fnosReceiptSHA256"], signed=fnos_signed_receipt(c))
        if openwrt is not None:
            need(received_openwrt(apk_receipt, openwrt, c)[2] == apk_snapshot, "OpenWrt handoff changed")
        if docker is not None:
            need(received_docker(receipt, docker, c)[2] == snapshot, "Docker handoff changed")
        if source_trust is not None:
            need(source_snapshot(source_trust) == initial_reports, "Docker source reports changed during verification")
        if fnos_publisher is not None:
            unchanged()
    return proof


def main():
    p=argparse.ArgumentParser(
        description=__doc__, allow_abbrev=False,
        epilog="Receipt JSON: source/tree full Git SHAs, binaries mapping amd64/arm64 to SHA-256, "
        "artifacts array with platform/architecture/absolute path/sha256. Both Linux rows may add "
        "nativeInventorySHA256 to bind native-evidence/happy-VERSION/ inventory and compile records. "
        "OpenWrt adds key/key_sha256 "
        "(one reviewed key in its directory). For build-qpkg.py outputs add only qdkFormat=native-fresh-v1; "
        "for build-pair.py QPKGs preserve qdkFormat=native-fresh-pair-v1 on both rows. "
        "the QDK header selects the payload. Held QPKG adds dataOffset/dataBytes/payloadSHA256. "
        "The two-member held marker layout requires explicit qdkFormat=held-shell-v1; "
        "legacy HELD.json receipts omit it. Verify the source-to-binary mapping and receipt SHA independently. "
        "An additional dsm/arm64 row is supported alongside dsm/amd64. Optional top-level "
        "fnosReceiptSHA256 pins the producer's fnos.json beside the FPK, binding Happy.lock.json "
        "and the Linux amd64 archive. Results do not qualify runtime, package signatures outside the OpenWrt check, or release.")
    p.add_argument("--receipt", required=True, type=Path, help="independently reviewed candidate cohort JSON")
    p.add_argument("--receipt-sha256", required=True, help="separately trusted SHA-256 of the whole receipt")
    p.add_argument("--apk-root", type=Path, help="reviewed OpenWrt x86 verifier runtime root")
    p.add_argument("--fnos-receipt-sha256", action=HandoffPin,
                   help="also require the independently reviewed fnos.json digest for a received trio")
    p.add_argument("--fnos-happy-public-key", action="append", help="Happy publisher public key, raw Ed25519 hex")
    p.add_argument("--fnos-happy-key-sha256", action="append", help="independently trusted Happy key fingerprint")
    p.add_argument("--fnos-happy-receipt-signature", action="append",
                   help="detached Happy signature for the received fnos.json; NOT an fnOS package signature")
    p.add_argument("--dsm-pair-sha256", action=HandoffPin,
                   help="require the same independently reviewed dsm-pair.json digest for a relocated pair")
    p.add_argument("--qnap-pair-sha256", action=HandoffPin,
                   help="require the same independently reviewed qnap-pair.json digest for a received pair")
    docker_options(p)
    openwrt_options(p)
    a=p.parse_args()
    publisher = (a.fnos_happy_public_key, a.fnos_happy_key_sha256, a.fnos_happy_receipt_signature)
    if any(publisher):
        if not a.fnos_receipt_sha256 or not all(value and len(value) == 1 for value in publisher):
            p.error("provide --fnos-receipt-sha256 and all three --fnos-happy-* inputs exactly once")
        publisher = tuple(value[0] for value in publisher)
    else:
        publisher = None
    try:
        need(a.receipt.is_absolute() and a.receipt == a.receipt.resolve(strict=True)
             and a.receipt.is_file() and H.fullmatch(a.receipt_sha256), "invalid detached receipt")
        with a.receipt.open("rb") as receipt:
            raw = receipt.read((64 << 10) + 1)
        need(0 < len(raw) <= 64 << 10 and sha256(raw).hexdigest() == a.receipt_sha256,
             "detached trusted receipt differs")
        c=obj(raw)
        with ExitStack() as held:
            proof=verify_candidate(c, a.apk_root, fnos_pin=a.fnos_receipt_sha256, qnap_pin=a.qnap_pair_sha256,
                                   dsm_pin=a.dsm_pair_sha256, openwrt=openwrt_trust(a, held), docker=docker_trust(a),
                                   source_trust=docker_source_trust(a), fnos_publisher=publisher)
            extra = {"dockerSourceEvidence":c["dockerSourceEvidence"]} if "dockerSourceEvidence" in c else {}
            print(json.dumps({"status":"same-native-bytes-only","source":c["source"],"tree":c["tree"],"artifacts":proof,
                              "release":False,"runtimeVerified":False, **extra},sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, EOFError, tarfile.TarError, zlib.error, subprocess.SubprocessError) as e:
        p.exit(1,"REFUSED: " + str(e) + "\n")


if __name__=="__main__":
    main()
