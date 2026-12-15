#!/usr/bin/env python3
"""Build an unsigned fresh-only Happy QPKG with pinned QDK 2.5.4 on Linux amd64."""
import argparse
from contextlib import ExitStack
from functools import partial
import gzip
import importlib.util
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("guard", HERE/"prepare-fresh-qinstall.py")
guard = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guard)
qdk = guard.QDK
need = qdk.need


def vendor(deb, work):
    raw = qdk.read_regular(deb, None, 4 << 20)
    need(qdk.digest(raw) == qdk.QDK_ASSET_SHA256, "not the pinned QDK 2.5.4 amd64 Debian asset")
    need(os.uname().machine == "x86_64" and os.geteuid() != 0
         and not any(os.path.lexists(p) for p in ("/sbin/qpkg", "/etc/config/qdk.conf",
                                                   "/etc/default_config/uLinux.conf")),
         "use an unprivileged Linux amd64 build host, not a NAS")
    # Extract only the approved build files. No Debian maintainer scripts.
    archive = subprocess.run(["/usr/bin/dpkg-deb", "--fsys-tarfile", "-"], input=raw, timeout=30,
                             env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, check=True,
                             stdout=subprocess.PIPE).stdout
    selected = {"usr/bin/qpkg_encrypt", "usr/share/QDK/bin/qbuild", "usr/share/QDK/qdk.conf",
                "usr/share/QDK/template/qpkg.cfg", "usr/share/QDK/template/package_routines",
                "usr/share/QDK/scripts/qinstall.sh"}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
        for member in tar:
            name = member.name.removeprefix("./")
            if name not in selected:
                continue
            selected.remove(name)
            need(member.isreg() and 0 < member.size <= 128 << 10, "unexpected QDK tool")
            dest = work/name
            dest.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(member) as src:
                dest.write_bytes(src.read())
            dest.chmod(0o700 if "/bin/" in name else 0o600)
    need(not selected, "incomplete QDK")
    source = (work/"usr/share/QDK/scripts/qinstall.sh").read_bytes()
    guarded = guard.patch_approved(source, qdk.read_regular(HERE/"fresh-install-guard.sh", None, 16 << 10))
    subprocess.run(["/bin/sh", "-n"], input=guarded, check=True, timeout=5,
                   env={"PATH": "/bin:/usr/bin", "LC_ALL": "C"})
    guard.write_output(work/"qinstall.sh", guarded)
    return guarded


def pack_data(project, roster, arch, target):
    # QDK's supported pre-packaged data path; avoid ambient rsync overrides.
    dirs = set()
    # Keep QDK_DATA_FILE independent of the clock and temporary filename.
    # Private archive from creation, even on group-sharing build hosts.
    with open(target, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as output, \
            gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0, compresslevel=9) as compressed, \
            tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path, pin in sorted(roster.items()):
            if "/" not in path:
                continue
            prefix, name = path.split("/", 1)
            need(prefix in ("shared", arch), "unexpected architecture in payload")
            for parent in reversed(Path(name).parents):
                if parent != Path(".") and parent not in dirs:
                    entry = tarfile.TarInfo("./"+str(parent))
                    entry.type, entry.mode = tarfile.DIRTYPE, 0o755
                    tar.addfile(entry)
                    dirs.add(parent)
            raw = qdk.read_regular(project/path, None, 64 << 20)
            need(qdk.digest(raw) == pin, "project member changed")
            entry = tarfile.TarInfo("./"+name)
            entry.size = len(raw)
            entry.mode = (project/path).stat().st_mode & 0o777
            tar.addfile(entry, io.BytesIO(raw))


def invoke(work, project, out, arch):
    env = {"PATH": str(work/"usr/bin")+":/usr/bin:/bin", "HOME": str(work), "LC_ALL": "C",
           "QDK_INSTALL_SCRIPT": str(work/"qinstall.sh"), "QDK_DATA_FILE": str(work/"data.tar.gz")}
    result = subprocess.run([work/"usr/share/QDK/bin/qbuild", "--root", project, "--build-arch", arch,
                             "--build-dir", out], cwd=work, env=env, timeout=300, capture_output=True)
    need(result.returncode == 0 and not result.stderr.strip(), "vendor qbuild failed or reported diagnostics")


def recover_inputs(project, review, stage):
    """Copy only fixed, approved members to the flat input format. Never source the project."""
    arch = review["qdkArch"]
    paths = {"qpkg.cfg": None, "package_routines": "package_routines",
             f"{arch}/share/source.json": None, f"{arch}/bin/happy": "happy",
             "shared/Happy.sh": "Happy.sh", "shared/share/happy/THIRD_PARTY_NOTICES.md": "THIRD_PARTY_NOTICES.md"}
    if review["format"] == qdk.ACTOR_FORMAT:
        paths[f"shared/{qdk.ACTOR_HOOK}"] = qdk.ACTOR_HOOK
        paths[f"{arch}/bin/{qdk.ACTOR_HELPER}"] = qdk.ACTOR_HELPER
    limits = qdk.member_limits(review["format"])
    programs = {"happy", "Happy.sh", qdk.ACTOR_HOOK, qdk.ACTOR_HELPER}
    need(project.is_absolute() and project.resolve(strict=True) == project, "noncanonical QDK project")
    stage.mkdir(mode=0o700)
    pins = {}
    with ExitStack() as stack:
        held = {}
        def visit(name, parent, prefix):
            fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            stack.callback(os.close, fd)
            st = os.fstat(fd)
            children = {key[len(prefix):].split("/")[0] for key in paths if key.startswith(prefix)}
            need(not st.st_mode & 0o022 and set(os.listdir(fd)) == children, "unexpected QDK directory or roster")
            held[parent, name] = qdk.stamp(st)
            for leaf in sorted(children):
                key = prefix+leaf
                if key not in paths:
                    visit(leaf, fd, key+"/")
                    continue
                role = paths[key]
                info = os.stat(leaf, dir_fd=fd, follow_symlinks=False)
                held[fd, leaf] = qdk.stamp(info)
                need(stat.S_IMODE(info.st_mode) == (0o755 if role in programs else 0o644), "project mode differs")
                raw = qdk.read_regular(leaf, fd, limits[role] if role else 65536)
                pins[key] = qdk.digest(raw)
                if role:
                    need(pins[key] == review["files"][role], "project differs from reviewed input")
                    with (stage/role).open("xb") as out:
                        out.write(raw)
                        os.fchmod(out.fileno(), 0o600)
                del raw
        visit(project, None, "")
        need(project.resolve(strict=True) == project and all(
            qdk.stamp(os.stat(name, dir_fd=fd, follow_symlinks=False)) == snapshot
            for (fd, name), snapshot in held.items()), "project changed during read")
    return pins


def stage_project(flat, prepared, review, work, *, project_pin=None):
    """Rebuild and check one reviewed project without invoking vendor tools."""
    stage = flat if prepared is None else work/"input"
    expected = None if prepared is None else recover_inputs(prepared, review, stage)
    if project_pin is not None:
        # Pin the original roster before any approved legacy cfg regeneration.
        need(expected is not None and qdk.project_digest(expected) == project_pin,
             "reviewed archived QDK project differs")
    files = qdk.approved_inputs(stage, review)
    project, out = work/"project", work/"build"
    roster = qdk.write_project(project, out, stage, files, review)
    del files
    # Always regenerate the configuration and source marker in private.
    if expected is not None and expected != roster:
        # Older ordinary projects lack the installed-payload pin. Only the
        # exact former template is valid; never copy its cfg into the build.
        legacy = qdk.config_bytes(dict(version=review["version"], minimumQTS=review["minimumQTS"]))
        need(review["format"] == qdk.FORMAT and expected == (roster | {"qpkg.cfg": qdk.digest(legacy)}),
             "prepared controls differ from reviewed project")
    return project, out, roster


def native_tools():
    # The offline reviewed-input path has no checkout or Go dependency.
    spec = importlib.util.spec_from_file_location("native_pair", HERE/"prepare-native-pair.py")
    tools = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tools)
    return tools


class ProductTransfer:
    """Shared by the one-target and two-target production receivers."""

    def __init__(self, native, stack):
        self.native, self.stack = native, stack
        self.handles, self.records = {}, {}

    def read_record(self, path, arch, pin):
        need(path.name == arch+"-product.json" and qdk.match(qdk.HASH, pin),
             "unexpected transferred product record")
        self.hold(path)
        raw = qdk.read_regular(path, None, 16 << 20)
        need(qdk.digest(raw) == pin, "original product record digest differs")
        self.records[arch] = self.native.parse_closed_json(raw)

    def hold(self, path, directory=False):
        if path in self.handles:
            return
        need(path.resolve(strict=True) == path, "expected canonical transferred path")
        fd = os.open(path, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
        self.stack.callback(os.close, fd)
        info = os.fstat(fd)
        need(not info.st_mode & 0o022 and (stat.S_ISDIR(info.st_mode) if directory else
             stat.S_ISREG(info.st_mode) and info.st_nlink == 1), "invalid transferred input")
        self.handles[path] = fd, qdk.stamp(info)

    def check(self):
        for path, (fd, before) in self.handles.items():
            need(qdk.stamp(os.fstat(fd)) == before == qdk.stamp(path.lstat())
                 and path.resolve(strict=True) == path, "transferred input changed")

    def verify(self, request, project, roster, source, arch, version, review):
        native = self.native
        for name in roster:
            path = request.prepared_project/name
            for parent in path.parents:
                if parent == request.prepared_project:
                    break
                self.hold(parent, True)
            self.hold(path)
        path = project/request.qdk_arch/"bin/happy"
        pin = review["files"]["happy"]
        evidence = self.records[arch]
        # Producer paths are labels only. Reconstruct the exact original
        # scripts/package.sh build command without opening those locations.
        relative = f"bin/packages/happy-{version}-linux-{arch}/happy"
        label = evidence["path"]
        need(isinstance(label, str) and Path(label).is_absolute() and label.endswith("/"+relative)
             and str(Path(label)) == label and ".." not in Path(label).parts and "\0" not in label,
             "unexpected original product path")
        need(isinstance(evidence["command"], list) and len(evidence["command"]) == 10, "invalid build record")
        output = evidence["command"][-2]
        need(output in (relative, label), "unexpected original output")
        command = ["sh", "scripts/go.sh", "build", "-trimpath", "-buildvcs=true",
                   "-ldflags", "-s -w", "-o", output, "./cmd/happy"]
        compiler, settings = native.build_metadata(path, "linux", arch, source, "product", offline_metadata=True)
        expected = dict(format="happy-native-build-verification-v1", kind="product",
                        scope="compile-and-metadata-only", **source, command=command,
                        environment=native.target_environment("linux", arch), exit=0, path=label,
                        sha256=pin, size=path.stat().st_size, goVersion=compiler, buildSettings=settings)
        if self.web_pin is not None:
            expected.update(format="happy-native-build-verification-v2", webDistSHA256=self.web_pin)
        need(native.digest(path) == pin and json.dumps(expected, sort_keys=True) ==
             json.dumps(evidence, sort_keys=True), "transferred native build record differs")

def native_snapshot(tools, version, project, review, *, transfer=None):
    native = tools.native
    native.package_request([version])
    target = review["qdkArch"]
    arch = tools.TARGETS[target]
    source = native.source_identity()
    need((source["sourceCommit"], source["sourceTree"]) == (review["revision"], review["tree"]),
         "native checkout differs from approved QDK review")
    offline = dict(GOPROXY="off", GONOPROXY="none", GOENV="off", GOFLAGS="", GOWORK="off", GOTELEMETRY="off")
    saved = {key: os.environ.get(key) for key in offline}
    try:
        os.environ.update(offline)
        if transfer is None:
            product = native.verified_program(tools.ROOT, version, arch, "product", source)
        else:
            received, request, roster = transfer
            received.check()
            received.verify(request, project, roster, source, arch, version, review)
            product = received.records[arch]
        need(product["sha256"] == review["files"]["happy"], "native product differs from approved QDK review")
        if review["format"] == qdk.ACTOR_FORMAT:
            tools.verify_helper(project/target/"bin"/qdk.ACTOR_HELPER, arch, source,
                                partial(native.read_go_metadata, offline_metadata=transfer is not None),
                                review["files"][qdk.ACTOR_HELPER])
        return source, product
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def transferred_record(args):
    path = getattr(args, "received_product_record", None)
    pin = getattr(args, "product_record_sha256", None)
    if path is None and pin is None:
        return None
    need(path is not None and qdk.match(qdk.HASH, pin) and getattr(args, "native_version", None)
         and getattr(args, "prepared_project", None) is not None and qdk.match(qdk.HASH, getattr(args, "project_pin", None)),
         "supply --native-version, --prepared-project, --project-sha256, --received-product-record and --product-record-sha256 together")
    return path


def build(args):
    with ExitStack() as stack:
        return build_single(args, stack)


def checked_data(project, roster, arch, destination, pin=None, data_only=False):
    """Use the same deterministic rebuild for pair preflight and actual QDK input."""
    pack_data(project, roster, arch, destination)
    data = qdk.read_regular(destination, None, 140 << 20)
    if data_only or pin is not None:
        verify_payload(data, roster)
        need(pin is None or qdk.digest(data) == pin, "QDK data differs from independent approval")
    return data


def build_single(args, stack):
    qdk.output_path(args.output)
    prepared = getattr(args, "prepared_project", None)
    need((prepared is None) != (args.input is None), "choose one QDK project or flat input")
    data_only = getattr(args, "stage_data_only", False)
    data_pin = getattr(args, "data_sha256", None)
    need((data_only or args.output.suffix == ".qpkg") and not args.output.is_relative_to(prepared or args.input),
         "invalid QPKG path")
    if data_only:
        parent = args.output.parent.stat()
        need(args.qdk_deb is None and data_pin is None and parent.st_uid == os.geteuid()
             and stat.S_IMODE(parent.st_mode) == 0o700, "expected a private data-only destination")
    record = transferred_record(args)
    version = getattr(args, "native_version", None)
    tools = native_tools() if version is not None else None
    if tools is not None:
        need(not args.output.is_relative_to(tools.ROOT), "native output must be outside the checkout")
        need(not any(key in os.environ for key in ("GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE")),
             "use an ordinary clean checkout without Git path overrides")
    if record is not None:
        received = ProductTransfer(tools.native, stack)
        for directory in (record.parent, args.review.parent, prepared):
            need(directory.is_absolute() and not args.output.is_relative_to(directory),
                 "separate canonical transfer inputs required")
            received.hold(directory, True)
        received.hold(args.review)
        arch = tools.TARGETS[args.qdk_arch]
        received.read_record(record, arch, args.product_record_sha256)
        received.web_pin = tools.native.build_web_pin(received.records[arch], "product")
        received.check()
    review = qdk.review(args.review, args.review_sha256)
    need(review["qdkArch"] == args.qdk_arch, "target differs from review")
    if data_only:
        need(args.output.name == f'Happy_{review["version"]}_{args.qdk_arch}.data.tar.gz',
             "use the exact reviewed version and architecture in the data file name")
    elif record is not None:
        need(args.output.name == f'Happy_{review["version"]}_{args.qdk_arch}.qpkg',
             "use the exact received QPKG version and architecture in the output name")
    with tempfile.TemporaryDirectory(prefix=".happy-qdk-", dir=args.output.parent) as tmp:
        work = Path(tmp)
        project, out, roster = stage_project(args.input, prepared, review, work,
                                             project_pin=getattr(args, "project_pin", None))
        if tools is not None:
            transfer = (received, args, roster) if record is not None else None
            initial = native_snapshot(tools, version, project, review, transfer=transfer)
            if transfer is not None:
                received.check()
        data = checked_data(project, roster, args.qdk_arch, work/"data.tar.gz", data_pin, data_only)
        if data_only:
            raw = data
        else:
            guarded = vendor(args.qdk_deb, work)
            invoke(work, project, out, args.qdk_arch)
            name = f'Happy_{review["version"]}_{args.qdk_arch}.qpkg'
            raw = qdk.read_regular(out/name, None, 144 << 20)
            verify(raw, data, guarded, roster, review["version"])
        candidate = work/"verified"
        with candidate.open("xb") as stream:
            stream.write(raw)
            os.fchmod(stream.fileno(), 0o600)
            os.fsync(stream.fileno())
        digest = qdk.digest(raw)
        with candidate.open("rb") as stream:
            need(hashlib.file_digest(stream, "sha256").hexdigest() == digest, "QPKG disk readback differs")
        if tools is not None:
            need(native_snapshot(tools, version, project, review, transfer=transfer) == initial,
                 "native build evidence changed during QDK build")
        if record is not None:
            received.check()
        os.link(candidate, args.output)
        return digest


# QDK 2.5.4 unsigned Happy wrapper, including the executable arch_ok
# predicate and its call before find_base, extraction and qinstall.sh.
# Keep the target-specific CPU and every command pinned, not just a match
# for a string that could occur inside a comment or an unused function.
HEADER_SHA256 = {
    "x86_64": "352ae1dd7e006f38760b9dea628296e23ec2ba2998ae731ef4a0274f4f7d7a1b",
    "arm_64": "7e560675cf3e471995bf7f6c760b9858478e0b8e1dc2cdb028b4f72fa11cb2fb",
}


def verify_header(header, roster, version, control_size, data_size):
    targets = [arch for arch in HEADER_SHA256 if arch+"/bin/happy" in roster]
    need(len(targets) == 1 and b"\0" not in header, "invalid QPKG target or header")
    fields = (
        f'"Happy" "{version}"\n',
        f'\nscript_len={len(header)}\n',
        f'\noffset=$(/usr/bin/expr $script_len + {control_size})\n',
        f' count={(data_size+1023)//1024} of=',
        f' f.seek({data_size});',
        f'\noffset=$(/usr/bin/expr $offset + {data_size})\n',
    )
    for index, field in enumerate(fields):
        exact = field.encode("ascii")
        need(header.count(exact) == 1, "QPKG header field differs")
        header = header.replace(exact, bytes((0, index, 0)))
    # qbuild also puts the version in both the wrong_arch_msg assignment
    # and the log_tool argument. Match BOTH against this release before
    # restoring the text in the original 0.1.2 template. The unchanged
    # whole-header pin still checks every command, placement and CPU gate.
    message = b'[App Center] Failed to install Happy %s. Installation package is incompatible. Use the correct package.'
    expected = message % version.encode("ascii")
    need(header.count(expected) == 2, "QPKG header error messages differ from package version")
    header = header.replace(expected, message % b"0.1.2")
    need(qdk.digest(header) == HEADER_SHA256[targets[0]], "QPKG header or target CPU differs")


def verify_payload(data, roster):
    # qinstall extracts these relative names directly under the Happy package
    # root. Matching qbuild's input alone cannot establish mode or membership.
    targets = [arch for arch in qdk.MACHINES if arch+"/bin/happy" in roster]
    need(len(targets) == 1, "ambiguous payload architecture")
    arch = targets[0]
    programs = {arch+"/bin/happy", "shared/Happy.sh"}
    markers = {arch+"/share/source.json", "shared/share/happy/THIRD_PARTY_NOTICES.md"}
    optional = {arch+"/bin/"+qdk.ACTOR_HELPER, "shared/"+qdk.ACTOR_HOOK}
    if optional.intersection(roster):
        programs |= optional
    need(set(roster) == programs | markers | {"qpkg.cfg", "package_routines"},
         "unexpected payload roster")
    block = tarfile.BLOCKSIZE
    with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as source:
        seen = set()
        for key in sorted(programs | markers):
            name = key.split("/", 1)[1]
            for parent in reversed(Path(name).parents):
                if parent == Path(".") or parent in seen:
                    continue
                directory = tarfile.TarInfo("./"+str(parent))
                directory.type, directory.mode = tarfile.DIRTYPE, 0o755
                need(source.read(block) == directory.tobuf(tarfile.USTAR_FORMAT),
                     "QPKG payload directory differs")
                seen.add(parent)
            header = source.read(block)
            size = tarfile.TarInfo.frombuf(header, "utf-8", "strict").size
            expected = tarfile.TarInfo("./"+name)
            expected.mode, expected.size = (0o755 if key in programs else 0o644), size
            need(0 < size <= 64 << 20 and header == expected.tobuf(tarfile.USTAR_FORMAT),
                 "QPKG payload path, mode or type differs")
            digest = hashlib.sha256()
            left = size
            while left:
                chunk = source.read(min(left, 1 << 20))
                need(chunk, "truncated QPKG payload")
                digest.update(chunk)
                left -= len(chunk)
            pad = -size % block
            need(digest.hexdigest() == roster[key] and source.read(pad) == bytes(pad),
                 "QPKG payload content differs")
        # The project packer always writes two EOF blocks then record padding.
        tail = 2*block
        tail += -(source.tell()+tail) % tarfile.RECORDSIZE
        need(source.read(tail+1) == bytes(tail), "QPKG payload tail differs")


def verify(raw, data, guarded, roster, version):
    # The outer shell is not executed. Read back the two sections at the
    # same byte offsets advertised by the QDK 2.5.4 self-extracting header.
    header = raw[:65536]
    def number(pattern):
        match = re.search(pattern, header)
        need(match is not None, "missing QPKG offset")
        return int(match[1])
    start = number(rb"\nscript_len=([0-9]{1,5})\n")
    length = number(rb"\noffset=\$\(/usr/bin/expr \$script_len \+ ([0-9]{1,7})\)\n")
    size = number(rb"\noffset=\$\(/usr/bin/expr \$offset \+ ([0-9]{1,10})\)\n")
    end = start+length
    need(raw.startswith(b"#!/bin/sh\n") and b"/bin/sh qinstall.sh " in raw[:start]
         and raw[:start].endswith(b"\nexit 1\n") and 0 < length <= 1 << 20
         and size == len(data) and end+size+100 == len(raw)
         and memoryview(raw)[end:end+size] == data, "QPKG layout or payload differs")
    need(re.fullmatch(rb" {40}[ 0-9]{10} {10}", raw[-100:-40])
         and raw[-60:-50].strip().isdigit()
         and raw[-40:] == b"Happy".ljust(20)+version.encode().ljust(10)+b"QNAPQPKG  ",
         "QPKG trailer differs")
    verify_header(raw[:start], roster, version, length, size)
    verify_payload(data, roster)
    controls = read_controls(raw[start:end])
    expected = {"qpkg.cfg": roster["qpkg.cfg"], "package_routines": roster["package_routines"],
                "qinstall.sh": qdk.digest(guarded)}
    need({k:qdk.digest(v) for k,v in controls.items()} == expected,
         "QPKG guarded installer or approved controls differ")


def read_controls(wrapper):
    need(0 < len(wrapper) <= 1 << 20, "invalid QPKG control size")
    with tarfile.open(fileobj=io.BytesIO(wrapper), mode="r:") as outer:
        need(outer.getnames() == ["control.tar.gz"], "unexpected QPKG control wrapper")
        member = outer.getmembers()[0]
        need(member.isreg() and not member.issparse() and member.size <= len(wrapper), "invalid control archive")
        with outer.extractfile(member) as compressed, gzip.GzipFile(fileobj=compressed) as gz:
            control = gz.read((1 << 20)+1)
            need(len(control) <= 1 << 20, "oversized control archive")
    expected = {"qpkg.cfg", "package_routines", "qinstall.sh"}
    controls = {}
    with tarfile.open(fileobj=io.BytesIO(control), mode="r:") as archive:
        seen = set()
        for entry in archive:
            name = entry.name.removeprefix("./")
            need(name not in seen and not entry.pax_headers and not entry.issparse(), "invalid control member")
            seen.add(name)
            if name == "." and entry.isdir():
                continue
            need(entry.isreg() and 0 < entry.size <= 128 << 10, "unexpected control entry")
            with archive.extractfile(entry) as stream:
                content = stream.read()
            if name == "built_info":
                need(re.fullmatch(rb"time = [0-9]{8}\n", content), "invalid QDK build date")
            else:
                need(name in expected and entry.mode == (0o755 if name == "qinstall.sh" else 0o644),
                     "QPKG guarded installer or approved controls differ")
                controls[name] = content
        need(seen == {".", "built_info", *expected}, "incomplete QPKG controls")
    return controls


class StoreOnce(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error(option_string+" must not be repeated")
        setattr(namespace, self.dest, value)


def parse(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument("--input", type=Path, action=StoreOnce, help="reviewed flat input directory")
    inputs.add_argument("--prepared-project", type=Path, action=StoreOnce, help="prepare-qdk-project.py output")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--qdk-deb", type=Path, action=StoreOnce)
    mode.add_argument("--stage-data-only", action=qdk.Once, nargs=0, default=False,
                      help="export a reviewed inner data archive, not a QPKG; no QDK required")
    parser.add_argument("--data-sha256", action=StoreOnce,
                        help="require the rebuilt inner archive to match this approved digest before qbuild")
    for option in ("review", "output"):
        parser.add_argument("--"+option, type=Path, required=True, action=StoreOnce)
    parser.add_argument("--review-sha256", required=True, action=StoreOnce)
    parser.add_argument("--project-sha256", dest="project_pin", action=StoreOnce,
                        help="original approved preparation report projectSHA256, only with --prepared-project")
    parser.add_argument("--qdk-arch", required=True, choices=sorted(qdk.MACHINES), action=StoreOnce)
    parser.add_argument("--native-version", action=StoreOnce,
                        help="also check this clean checkout for the matching Linux product and any local actor")
    parser.add_argument("--received-product-record", type=Path, action=StoreOnce,
                        help="original amd64-product.json or arm64-product.json for one archived project")
    parser.add_argument("--product-record-sha256", action=StoreOnce,
                        help="independently approved digest of --received-product-record")
    args = parser.parse_args(argv)
    if args.data_sha256 is not None and (args.stage_data_only or not qdk.match(qdk.HASH, args.data_sha256)):
        parser.error("--data-sha256 requires a full digest and --qdk-deb")
    if args.project_pin is not None and (
            args.prepared_project is None or not qdk.match(qdk.HASH, args.project_pin)):
        parser.error("supply a valid original project digest with --prepared-project")
    try:
        transferred_record(args)
    except ValueError as error:
        parser.error(str(error))
    return args


if __name__ == "__main__":
    args = parse()
    try:
        digest = build(args)
    except (OSError, ValueError, EOFError, tarfile.TarError, RecursionError, subprocess.SubprocessError,
            KeyError, TypeError, AttributeError) as error:
        raise SystemExit(f"QPKG build refused: {error}") from None
    if args.stage_data_only:
        print(json.dumps({"status": "qdk-data-only", "sha256": digest, "qdkArch": args.qdk_arch,
                          "qpkgBuilt": False, "signed": False, "installed": False, "runtimeVerified": False}))
        raise SystemExit(0)
    print(json.dumps({"status": "unsigned-fresh-qpkg-read-back", "sha256": digest, "qdkVersion": "2.5.4",
                      "qdkArch": args.qdk_arch, "signed": False, "installed": False, "runtimeVerified": False}))
