#!/usr/bin/env python3
"""From a clean same-revision Linux checkout: python3 -IB /trusted/tools/package-linux-portable.py ...
Require independent pins. Run only offline SBOM tooling, never rebuild or launch Happy.
"""
import argparse
from contextlib import ExitStack, contextmanager
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import tarfile
import tempfile


def need(ok, message):
    if not ok:
        raise ValueError(message)


def regular(path):
    info = path.lstat()
    need(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode), "expected regular input")
    return info


def git(*args):
    return subprocess.check_output(["git", "--no-optional-locks", *args])


def tracked(name, revision):
    path = Path.cwd()/name
    regular(path)
    data = git("cat-file", "blob", revision+":"+name)
    need(path.read_bytes() == data, "checkout differs from reviewed input")
    return data


def review(a, native):
    root = Path.cwd()
    native.package_request([a.version])
    source = native.source_identity(root)
    need(source["sourceCommit"] == a.revision and source["sourceTree"] == a.tree,
         "reviewed source differs")
    record = native.record_path(root, a.version, a.arch, "product")
    name = f"happy-{a.version}-linux-{a.arch}"
    binary = root/"bin/packages"/name/"happy"
    need(regular(record).st_nlink == 1 and regular(binary).st_nlink == 1
         and native.digest(record) == a.record_sha256 and native.digest(binary) == a.product_sha256,
         "expected original product and record")
    if getattr(a, "transferred_record_sha256", None) is not None:
        # Same transfer rules as Docker/OpenWrt, for only the selected arch.
        # The original absolute path is metadata only, never opened or resolved.
        product = native._verified_program(root, a.version, a.arch, "product", source,
                                           a.transferred_record_sha256, offline_metadata=True)
    else:
        doc = native.closed_json(record)
        need(doc["command"] == ["sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=true",
                                "-ldflags", "-s -w", "-o", str(binary), "./cmd/happy"],
             "unexpected product build command")
        product = native.verified_program(root, a.version, a.arch, "product", source)
    need(product["verificationSHA256"] == a.record_sha256 and product["sha256"] == a.product_sha256
         and product["path"] == str(binary)
         and native.product_web_pin(root, a.version, a.arch, product) == a.web_sha256
         and native.web_entry_snapshot(root) == a.web_sha256, "product or frontend evidence differs")
    return binary, source


def inputs(a, native):
    result = {}
    for name in ("README.md", "THIRD_PARTY_NOTICES.md", "docs/rollback.md", "docs/local-identity.md",
                 "docs/password-policy.md", *native.OPERATOR_GUIDES):
        result[name] = tracked(name, a.revision)
    result[native.MCP_CHECKER] = native.tracked_mcp_checker(a.revision)
    for tool in (native.STORAGE_CHECKER, native.LEAF_CHECKER, native.POLICY_IMPORTER):
        result["scripts/"+tool] = native.tracked_linux_checker(tool, a.revision)
    for pattern in ("web/public/brand/licenses/*", "docs/reference/licenses/go-x-*-LICENSE.md",
                    "web/public/licenses/ip2region-MIT.md"):
        names = git("ls-files", "-z", "--", pattern).decode().rstrip("\0").split("\0")
        need(all(names), "missing license files")
        for name in names:
            key = "licenses/"+Path(name).name
            need(key not in result and key != "licenses/Vue-MIT.txt", "duplicate license")
            result[key] = tracked(name, a.revision)
    vue = Path.cwd()/"web/node_modules/vue/LICENSE"
    regular(vue)
    result["licenses/Vue-MIT.txt"] = native.read_build_metadata(vue)
    need(hashlib.sha256(result["licenses/Vue-MIT.txt"]).hexdigest() == a.vue_license_sha256,
         "installed Vue license differs")
    return result


@contextmanager
def held_output(out, expected):
    # Keep staging, cleanup and no-replace publication on one directory even
    # if its original name disappears during the two SBOM calls.
    fd = os.open(out, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        held = Path("/proc/self/fd")/str(fd)
        need(os.path.samestat(expected, held.stat()) and held.resolve(strict=True) == out,
             "destination changed")
        yield held
    finally:
        os.close(fd)


def archive(dest, binary_fd, payload, epoch):
    prefix = dest.name.removesuffix(".tar.gz")+"/"
    # Keep the full Git epoch on tar members; gzip only has 32 bits for
    # mtime and must not encode the wall clock or staging filename.
    with (dest.open("xb") as raw,
          gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=0) as compressed,
          tarfile.open(fileobj=compressed, mode="w") as tar):
        for name in ["happy", *sorted(payload)]:
            info = tarfile.TarInfo(prefix+name)
            info.mtime = epoch
            if name == "happy":
                info.mode = 0o755
                with os.fdopen(os.dup(binary_fd), "rb") as source:
                    need(stat.S_ISREG(os.fstat(binary_fd).st_mode), "expected regular product")
                    source.seek(0)
                    info.size = os.fstat(source.fileno()).st_size
                    tar.addfile(info, source)
            else:
                info.mode = 0o644
                info.size = len(payload[name])
                tar.addfile(info, io.BytesIO(payload[name]))


def package(a):
    root = Path.cwd()
    need(sys.platform == "linux" and not any(k.startswith("GIT_") for k in os.environ),
         "use an ordinary Linux checkout without Git overrides")
    os.environ.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_TERMINAL_PROMPT="0",
                      GOPROXY="off", GONOPROXY="none", GOSUMDB="off", GOTOOLCHAIN="local",
                      GOENV="off", GOWORK="off", GOFLAGS="", GOTELEMETRY="off", npm_config_offline="true")
    if a.transferred_record_sha256 is not None:
        need(a.record_sha256 is None, "choose either original or transferred record")
        a.record_sha256 = a.transferred_record_sha256
    need(re.fullmatch("[0-9a-f]{40}", a.revision) and re.fullmatch("[0-9a-f]{40}", a.tree)
         and all(re.fullmatch("[0-9a-f]{64}", pin) for pin in
                 (a.record_sha256, a.product_sha256, a.web_sha256, a.vue_license_sha256)), "invalid pins")
    need(git("rev-parse", "HEAD").decode().strip() == a.revision and
         git("rev-parse", "HEAD^{tree}").decode().strip() == a.tree, "wrong checkout")
    scripts = root/"scripts"
    for name in ("native-packages.py", "verify-packages.py", "web_build_sbom.py", "go.sh", "sbom.go"):
        tracked("scripts/"+name, a.revision)
    for name in (".go-version", "go.mod", "go.sum", "web/package-lock.json", "web/package.json"):
        tracked(name, a.revision)
    pinned_go = "go" + (root/".go-version").read_text().strip()
    need(subprocess.check_output(["go", "env", "GOVERSION"], text=True).strip() == pinned_go,
         "install the pinned Go reader locally")
    sys.path.insert(0, str(scripts))
    verifier = runpy.run_path(str(scripts/"verify-packages.py"))
    native = verifier["build"]
    native.package_request([a.version])
    pair = (native.record_path(root, a.version, a.arch, "product"),
            root/"bin/packages"/f"happy-{a.version}-linux-{a.arch}"/"happy")
    with ExitStack() as custody:
        # Hold every receiver-side ancestor below this checkout. A copied
        # replacement directory can present the same bytes at the same path.
        parents = {}
        for path in pair:
            for directory in path.parents:
                if directory == root:
                    break
                if directory in parents:
                    continue
                need(directory.resolve(strict=True) == directory, "noncanonical input parent")
                fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                custody.callback(os.close, fd)
                parents[directory] = os.fstat(fd)
        initial, handles = {}, {}
        for path in pair:
            stamp = native.OpenWrtProducts.stamp(path)
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            custody.callback(os.close, fd)
            held = os.fstat(fd)
            need((held.st_dev, held.st_ino, held.st_size, held.st_mtime_ns, held.st_ctime_ns) == stamp
                 and stat.S_ISREG(held.st_mode) and held.st_nlink == 1, "changed product input")
            initial[path] = stamp
            handles[path] = fd

        def unchanged():
            for path, original in parents.items():
                current = path.lstat()
                need(os.path.samestat(original, current) and original.st_ctime_ns == current.st_ctime_ns,
                     "product directory changed during packaging")
            need(all(native.OpenWrtProducts.stamp(path) == stamp for path, stamp in initial.items()),
                 "product or record changed during packaging")

        unchanged()
        return assemble(a, verifier, unchanged, handles[pair[1]])


def assemble(a, verifier, unchanged, binary_fd):
    root = Path.cwd()
    native = verifier["build"]
    binary, source = review(a, native)
    unchanged()
    out = a.output_directory
    info = out.lstat()
    need(out == out.resolve(strict=True) and stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
         and stat.S_IMODE(info.st_mode) == 0o700 and not out.is_relative_to(root),
         "use an existing private 0700 directory outside the checkout")
    dest = out/(binary.parent.name+".tar.gz")
    need(not os.path.lexists(dest), "occupied destination")
    data = inputs(a, native)
    with held_output(out, info) as held, tempfile.TemporaryDirectory(dir=held) as tmp:
        built = Path(tmp)/dest.name
        data["web.cdx.json"] = verifier["web_build_sbom"].generate(root/"web").encode()
        unchanged()
        # go run forwards stdin, not arbitrary inherited descriptors, to the
        # inventory helper. Never let either consumer select the ELF by name.
        data["core.cdx.json"] = subprocess.check_output(
            ["sh", "scripts/go.sh", "run", "scripts/sbom.go", "/proc/self/fd/0"], stdin=binary_fd)
        unchanged()
        archive(built, binary_fd, data, source["sourceDateEpoch"])
        # Only this internally generated staging path is descriptor-relative.
        # It must resolve to the exact temporary child of the reviewed output.
        parent = int(held.name)
        with os.fdopen(os.open(built, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            fd = stream.fileno()
            before = os.fstat(fd)
            need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= 1 << 30
                 and built.resolve(strict=True) == out/Path(tmp).name/dest.name, "unexpected stage")
            os.fsync(fd)
            pin = hashlib.file_digest(stream, "sha256").hexdigest()
            hashes = verifier["verify_legacy"](built, pin)
            need(hashes == dict({k:hashlib.sha256(v).hexdigest() for k,v in data.items()}, happy=a.product_sha256),
                 "portable archive payload differs")
            need(review(a, native) == (binary, source) and native.digest(built) == pin and
                 out.resolve(strict=True) == out and os.path.samestat(info, out.lstat())
                 and out.lstat().st_mode == info.st_mode and os.path.samestat(before, built.lstat())
                 and before.st_ctime_ns == os.fstat(fd).st_ctime_ns, "inputs or destination changed")
            unchanged()
            # Publish the verified inode, never a reopened temporary pathname.
            os.link(f"/proc/self/fd/{fd}", dest.name, dst_dir_fd=parent, follow_symlinks=True)
            need(os.path.samestat(before, built.lstat()), "stage changed during publication")
            built.unlink()
            os.fsync(fd)
            os.fsync(parent)
            current = dest.lstat()
            need(out.resolve(strict=True) == out and os.path.samestat(info, out.lstat()) and
                 os.path.samestat(before, current) and current.st_nlink == 1 and
                 current.st_size == before.st_size and current.st_mtime_ns == before.st_mtime_ns and
                 current.st_mode == before.st_mode, "publication changed")
    return dict(status="portable-archive-only", source=a.revision, tree=a.tree, architecture=a.arch,
                version=a.version, productSHA256=a.product_sha256, webDistSHA256=a.web_sha256,
                verificationSHA256=a.record_sha256, filename=dest.name, sha256=pin,
                runtimeVerified=False, release=False)


class Once(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error("repeated " + option_string)
        setattr(namespace, self.dest, value)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("version")
    parser.add_argument("arch", choices=("amd64", "arm64"))
    records = parser.add_mutually_exclusive_group(required=True)
    records.add_argument("--record-sha256", action=Once, help="original build in this checkout")
    records.add_argument("--transferred-record-sha256", action=Once,
                         help="independent SHA256 of unchanged product record copied with the single "
                              "reviewed ELF into the same relative bin/packages paths; retain matching web/dist")
    for arg in ("revision", "tree", "product-sha256", "web-sha256", "vue-license-sha256"):
        parser.add_argument("--"+arg, required=True, action=Once)
    parser.add_argument("--output-directory", required=True, type=Path, action=Once)
    os.umask(0o077)
    try:
        print(json.dumps(package(parser.parse_args()), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, tarfile.TarError):
        parser.exit(1, "Refused: check original source, reviewed pins, tooling and private destination.\n")
