#!/usr/bin/env python3
"""Build an unsigned fresh-only Happy QPKG with pinned QDK 2.5.4 on Linux amd64."""
import argparse
import gzip
import importlib.util
import hashlib
import io
import json
import os
from pathlib import Path
import re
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
    with tarfile.open(target, "w:gz", format=tarfile.USTAR_FORMAT) as tar:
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


def build(args):
    qdk.output_path(args.output)
    need(args.output.suffix == ".qpkg" and not args.output.is_relative_to(args.input), "invalid QPKG path")
    review = qdk.review(args.review, args.review_sha256)
    need(review["qdkArch"] == args.qdk_arch, "target differs from review")
    files = qdk.approved_inputs(args.input, review)
    with tempfile.TemporaryDirectory(prefix=".happy-qdk-", dir=args.output.parent) as tmp:
        work = Path(tmp)
        guarded = vendor(args.qdk_deb, work)
        project, out = work/"project", work/"build"
        roster = qdk.write_project(project, out, args.input, files, review)
        del files
        pack_data(project, roster, args.qdk_arch, work/"data.tar.gz")
        data = qdk.read_regular(work/"data.tar.gz", None, 140 << 20)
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
    need(qdk.digest(header) == HEADER_SHA256[targets[0]], "QPKG header or target CPU differs")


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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for option in ("input", "review", "qdk-deb", "output"):
        parser.add_argument("--"+option, type=Path, required=True)
    parser.add_argument("--review-sha256", required=True)
    parser.add_argument("--qdk-arch", required=True, choices=sorted(qdk.MACHINES))
    args = parser.parse_args()
    try:
        digest = build(args)
    except (OSError, ValueError, EOFError, tarfile.TarError, RecursionError, subprocess.SubprocessError) as error:
        parser.exit(1, f"QPKG build refused: {error}\n")
    print(json.dumps({"status": "unsigned-fresh-qpkg-read-back", "sha256": digest, "qdkVersion": "2.5.4",
                      "qdkArch": args.qdk_arch, "signed": False, "installed": False, "runtimeVerified": False}))
