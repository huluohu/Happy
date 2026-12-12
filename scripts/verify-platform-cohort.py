#!/usr/bin/env python3
"""Cross-check one local Happy candidate cohort; QPKG inputs must use the reviewed held QDK layout. No installation."""
import argparse
from hashlib import file_digest, sha256
import io
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tarfile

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
        need(file_digest(f, "sha256").hexdigest() == wanted, "different native Happy binary")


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
    verify_apk_dump(dump, row["architecture"], wanted)


def verify_apk_dump(dump, architecture, wanted):
    details = re.findall(r"(?m)^info:\n((?: +[^\n]*\n)+)", dump)
    need(len(details) == 1 and re.findall(r"(?m)^  name: (\S+)$", details[0]) == ["happy"],
         "OpenWrt package name differs")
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


def artifact(row, rev, tree, wanted, apk_root):
    platform, arch = row["platform"], row["architecture"]
    fields = {"platform", "architecture", "path", "sha256"}
    if platform == "openwrt":
        fields |= {"key", "key_sha256"}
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
        apk(path, row, wanted, apk_root)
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
        with tarfile.open(path) as outer:
            if platform == "linux":
                doc = metadata(outer, "manifest.json")
                need((doc["sourceCommit"],doc["sourceTree"],doc["arch"]) == (rev,tree,arch),
                     "Linux native source or platform differs")
                binary(outer, "happy", arch, wanted)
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
                top = docker_layer_chain(outer, layers, config, config_bytes, cfg,
                                         tags=record.get("RepoTags"), arch=arch, revision=rev)
                with outer.extractfile(top) as f, tarfile.open(fileobj=f) as tar:
                    binary(tar,"usr/local/bin/happy",arch,wanted,docker_executable=True)
            else:
                name = "package.tgz" if platform == "dsm" else "app.tgz"
                with select(outer, name, 64 << 20) as f, tarfile.open(fileobj=f) as tar:
                    if platform == "dsm":
                        marker = metadata(tar,"share/source.json")
                        need((marker["revision"],marker["tree"],marker["sha256"]) == (rev,tree,wanted),
                             "DSM payload provenance differs")
                    binary(tar,"bin/happy",arch,wanted)
    need(sha(path) == pinned, "artifact changed during verification")
    return {"platform":platform,"architecture":arch,"artifactSHA256":pinned,"happySHA256":wanted}


def main():
    p=argparse.ArgumentParser(
        description=__doc__, allow_abbrev=False,
        epilog="Receipt JSON: source/tree full Git SHAs, binaries mapping amd64/arm64 to SHA-256, "
        "artifacts array with platform/architecture/absolute path/sha256. OpenWrt adds key/key_sha256 "
        "(one reviewed key in its directory); held QPKG adds dataOffset/dataBytes/payloadSHA256. "
        "The two-member held marker layout requires explicit qdkFormat=held-shell-v1; "
        "legacy HELD.json receipts omit it. Verify the source-to-binary mapping and receipt SHA independently. "
        "Results do not qualify runtime, package signatures outside the OpenWrt check, or release.")
    p.add_argument("--receipt", required=True, type=Path, help="independently reviewed candidate cohort JSON")
    p.add_argument("--receipt-sha256", required=True, help="separately trusted SHA-256 of the whole receipt")
    p.add_argument("--apk-root", type=Path, help="reviewed OpenWrt x86 verifier runtime root")
    a=p.parse_args()
    try:
        need(a.receipt.is_absolute() and a.receipt == a.receipt.resolve(strict=True)
             and a.receipt.is_file() and H.fullmatch(a.receipt_sha256), "invalid detached receipt")
        with a.receipt.open("rb") as receipt:
            raw = receipt.read((64 << 10) + 1)
        need(0 < len(raw) <= 64 << 10 and sha256(raw).hexdigest() == a.receipt_sha256,
             "detached trusted receipt differs")
        c=obj(raw)
        need(set(c) == {"source","tree","binaries","artifacts"} and REV.fullmatch(c["source"])
             and REV.fullmatch(c["tree"]), "invalid source pins")
        need(set(c["binaries"]) == {"amd64","arm64"} and all(H.fullmatch(x) for x in c["binaries"].values()),
             "wrong native binary pins")
        rows=c["artifacts"]
        need(len(rows)==len(ROLES) and {(r["platform"],r["architecture"]) for r in rows}==ROLES,
             "incomplete, duplicate, or unsupported platform cohort")
        proof=[artifact(r,c["source"],c["tree"],c["binaries"][r["architecture"]],a.apk_root) for r in rows]
        print(json.dumps({"status":"same-native-bytes-only","source":c["source"],"tree":c["tree"],"artifacts":proof,
                          "release":False,"runtimeVerified":False},sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, EOFError, tarfile.TarError, subprocess.SubprocessError) as e:
        p.exit(1,"REFUSED: " + str(e) + "\n")


if __name__=="__main__":
    main()
