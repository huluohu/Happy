#!/usr/bin/env python3
"""Build and read back a local unsigned or developer-signed x86 fnOS FPK from a clean native release."""
import argparse
import base64
from contextlib import ExitStack
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import stat
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
project = runpy.run_path(str(HERE / "stage-project.py"))
need = project["need"]
FNPACK = "f1c8579c161b4dea79cbe193343a32a52b238a77312c73ade7672880408a0269"
# The fnOS developer certificate approved for signing releases. It is public:
# every signed package carries it. The matching private key never enters the
# repository.
CERTIFICATE = HERE / "developer.crt"
LIMIT = 128 << 20


def match(lock, source, product):
    need(lock["sourceCommit"] == source["sourceCommit"] and lock["sourceTree"] == source["sourceTree"],
         "native archive and clean source revision/tree differ")
    need(lock["members"]["app/bin/happy"]["sha256"] == product["sha256"],
         "native archive does not contain the verified Linux product")


def prepare(source, product, bundle, sha256, revision, version, icons, small, large, output):
    need(type(source["sourceDateEpoch"]) is int, "missing source epoch")
    project["stage"](bundle, sha256, revision, version, icons, small, large, output,
                     expected_epoch=source["sourceDateEpoch"])
    lock = json.loads((output / "Happy.lock.json").read_bytes(), object_pairs_hook=project["unique"])
    match(lock, source, product)
    return lock


def pack(tool, directory, key=None):
    need(tool.is_absolute() and tool == tool.resolve(strict=True), "expected canonical fnpack path")
    held = None
    if key is not None:
        need(key.is_absolute() and key == key.resolve(strict=True) and not key.is_relative_to(directory.parent),
             "expected a canonical developer key path outside the working area")
        # fnpack reads the key and certificate from their paths and refuses
        # descriptor paths ("Private key file is not readable"). The private-file
        # rule is checked here, nothing is copied, and the key stays held open
        # so a swap during the build is noticed.
        held = held_private(key, 16 << 10, "supply a private developer key file")
        read_certificate()
    stamp = project["custody"]["stamp"]
    try:
        with os.fdopen(os.open(tool, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as f:
            st = os.fstat(f.fileno())
            need(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= 16 << 20 and not st.st_mode & 0o7022
                 and os.access(tool, os.X_OK), "supply an already executable, independently approved fnpack")
            need(hashlib.file_digest(f, "sha256").hexdigest() == FNPACK, "expected pinned fnpack 1.3.4 linux-amd64")
            fd = f.fileno()
            # Hold the reviewed executable. Do not add execute bits, download,
            # import certificates or read the operator's default signing profile.
            command = [f"/proc/self/fd/{fd}", "build", "--directory", str(directory)]
            if held is not None:
                command += ["--key", str(key), "--cert", str(CERTIFICATE)]
            else:
                command.append("--nosign")
            subprocess.run(command, pass_fds=(fd,), cwd=directory, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, timeout=180, check=True, umask=0o022,
                           env={"PATH": "/usr/bin:/bin", "LANG": "C", "HOME": str(directory.parent),
                                "TMPDIR": str(directory.parent)})
            need(stamp(os.fstat(fd)) == stamp(st) == stamp(tool.lstat()), "fnpack changed during execution")
            if held is not None:
                need(stamp(os.fstat(held)) == stamp(key.lstat()), "developer key changed during execution")
    finally:
        if held is not None:
            os.close(held)
    outputs = list(directory.glob("*.fpk"))
    need(len(outputs) == 1, "expected exactly one local fnpack output")
    return outputs[0]


def held_private(path, limit, message):
    # Only private inputs take this rule; the approved certificate is public
    # (see read_certificate). The returned descriptor keeps the file open so
    # a swap during the build is noticed.
    need(path.is_absolute() and path == path.resolve(strict=True), "expected canonical " + path.name + " path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    st = os.fstat(fd)
    need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid()
         and 0 < st.st_size <= limit and not st.st_mode & 0o177, message)
    return fd


def read_certificate():
    # The certificate is public and approved with the source; the release's
    # tree hash covers it, so only its location and shape are checked here.
    # The readback requires exactly this signer inside the package.
    need(CERTIFICATE.resolve(strict=True) == CERTIFICATE and CERTIFICATE.is_file()
         and 0 < CERTIFICATE.stat().st_size <= 64 << 10, "the approved developer certificate is unreadable")
    return CERTIFICATE.read_bytes()


SIGNATURE_MEMBERS = {"META-INF/checksums.json": 1 << 20, "META-INF/developer.crt": 64 << 10,
                     "META-INF/signature.json": 16 << 10}


def certificate_digest(certificate):
    # fnpack records the SHA-256 of the certificate in DER form.
    body = b"".join(line for line in certificate.splitlines()
                    if line and not line.startswith(b"-----"))
    return hashlib.sha256(base64.b64decode(body, validate=True)).hexdigest()


def verify_signature(controls, digest, certificate):
    # fnOS verifies the RSA signature when the package is installed. The
    # readback requires that the package carries exactly the approved signer
    # and a checksum list that covers every other member of the archive.
    need(controls["META-INF/developer.crt"] == certificate, "package carries a different developer certificate")
    checksums = json.loads(controls["META-INF/checksums.json"])
    need(type(checksums) is dict and set(checksums) == {"version", "hash", "files"}
         and checksums["version"] == 1 and checksums["hash"] == "sha256" and type(checksums["files"]) is list
         and all(type(row) is dict and set(row) == {"path", "sha256"} and type(row["path"]) is str
                 and re.fullmatch(r"[0-9a-f]{64}", row["sha256"]) for row in checksums["files"]),
         "invalid fnOS package checksum list")
    listed = {row["path"]: row["sha256"] for row in checksums["files"]}
    need(len(listed) == len(checksums["files"]) and listed == digest, "fnOS checksum list does not cover the package")
    signature = json.loads(controls["META-INF/signature.json"])
    need(type(signature) is dict and set(signature) == {"version", "algorithm", "certificate_sha256", "signature"}
         and signature["version"] == 1 and signature["algorithm"] == "RSA-SHA256"
         and signature["certificate_sha256"] == certificate_digest(certificate)
         and type(signature["signature"]) is str and len(base64.b64decode(signature["signature"], validate=True)) == 256,
         "invalid fnOS package signature record")


def manifest(raw, version, checksum):
    expected = dict(line.split("=", 1) for line in project["metadata"](version)["manifest"].splitlines())
    expected["checksum"] = checksum
    fields = []
    for line in raw.decode("utf-8").splitlines():
        key, sep, value = line.partition("=")
        need(sep and key.strip(), "invalid generated manifest")
        fields.append((key.strip(), value.strip()))
    actual = project["unique"](fields)
    # The pinned fnpack 1.3.4 writes both empty desktop defaults for a
    # service-only project. Neither a partial pair nor a UI entry is valid.
    need(actual == expected or actual == {**expected, "desktop_uidir": "", "desktop_applaunchname": ""},
         "generated manifest or app checksum differs")


def check_distribution(pins, inventory):
    # The received lock binds bytes but does not define which records
    # accompany the product. Use the same inventory as native staging.
    message = "incomplete or inconsistent fnOS distribution"
    need(inventory is not None, message)
    notices = project["runtime_notices"](inventory)
    need(all(isinstance(value, str) for value in notices.values()), message)
    expected = {"share/happy/" + name: (limit, None)
                for name, limit in project["DISTRIBUTION"].items()}
    expected.update({"share/happy/notices/" + name: (1 << 20, digest)
                     for name, digest in notices.items()})
    need({key for key in pins if key == "share" or key.startswith("share/")} == set(expected), message)
    for name, (limit, digest) in expected.items():
        pin = pins[name]
        need(type(pin["mode"]) is int and pin["mode"] == 0o644
             and type(pin["bytes"]) is int and 0 < pin["bytes"] <= limit
             and (digest is None or pin["sha256"] == digest), message)


def check_members(archive, pins, special, extra_dirs=(), *, application=False):
    if application:
        need({name for name in pins if name == "bin" or name.startswith("bin/")} == {"bin/happy"},
             "expected only the fnOS executable in bin")
    dirs = set(extra_dirs)
    for path in pins:
        dirs.update(str(parent) for parent in PurePosixPath(path).parents if str(parent) != ".")
    known = set(pins) | set(special) | dirs
    seen, result = set(), {}
    inventory = None
    for item in archive:
        name = item.name
        need(name in known and name not in seen and not item.pax_headers and
             item.offset_data + item.size <= LIMIT, "unexpected, duplicate or oversized FPK member")
        seen.add(name)
        if name in dirs:
            need(item.isdir() and item.mode in (0o700, 0o755) and not item.size, "invalid FPK directory")
            continue
        need(item.isreg() and not item.issparse() and item.size > 0, "expected regular FPK member")
        with archive.extractfile(item) as member:
            if name in special:
                need(item.size <= special[name] and item.mode in (0o600, 0o644), "unsafe FPK control")
                result[name] = member.read()
            else:
                pin = pins[name]
                message = "packed member differs from the reviewed project: " + name
                need(item.mode == pin["mode"] and item.size == pin["bytes"], message)
                if not application and name in project["ICONS"]:
                    need(type(pin["mode"]) is int and item.mode == 0o644
                         and type(pin["bytes"]) is int and item.size <= project["ICON_LIMIT"],
                         "invalid fnOS icon record")
                    data = member.read(item.size + 1)
                    need(len(data) == item.size and project["digest"](data) == pin["sha256"], message)
                    project["check_icon"](name, data)
                elif application and name == "bin/happy":
                    # A matching lock and archive can still disagree with
                    # the executable contract used by setup and staging.
                    need(type(pin["mode"]) is int and type(pin["bytes"]) is int
                         and item.mode == 0o755 and 64 <= item.size <= project["custody"]["ELF_MAX_BYTES"],
                         "invalid fnOS executable record")
                    raw = member.read(item.size + 1)
                    need(len(raw) == item.size and project["digest"](raw) == pin["sha256"], message)
                    project["check_product"](raw)
                    del raw
                elif application and name == "share/happy/notices/inventory.json":
                    need(item.size <= 1 << 20, "oversized fnOS distribution inventory")
                    inventory = member.read(item.size + 1)
                    need(len(inventory) == item.size and project["digest"](inventory) == pin["sha256"], message)
                else:
                    need(hashlib.file_digest(member, "sha256").hexdigest() == pin["sha256"], message)
    need(seen == known, "incomplete FPK member roster")
    project["check_tar_end"](archive, LIMIT)
    if application:
        check_distribution(pins, inventory)
    return result


def verify(path, lock, certificate=None):
    members = lock["members"]
    # Use the trusted source matching this release, not the received lock,
    # to define the package's execution and manager configuration surface.
    # fnpack adds its app checksum to the original manifest separately.
    expected = {name: dict(mode=mode, bytes=len(raw), sha256=project["digest"](raw))
                for name, (raw, mode) in project["package_owned"](lock["version"]).items()}
    controls = {name: pin for name, pin in members.items()
                if name == "manifest" or name.startswith(("cmd/", "config/", "app/libexec/"))}
    need(controls == expected, "package-owned commands or configuration differ from the reviewed source")
    # A consistent lock and receipt must not silently redefine the stage:
    # the wizard is empty and no unrelated project files are distributed.
    need(project["ICONS"].keys() <= members.keys(), "missing fnOS icon")
    need(all(name in expected or name in project["ICONS"] or name.startswith(("app/bin/", "app/share/"))
             for name in members), "unexpected file outside package-owned roles")
    top = {k: v for k, v in members.items() if k != "manifest" and not k.startswith("app/")}
    app = {k[4:]: v for k, v in members.items() if k.startswith("app/")}
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC), "rb") as f:
        st = os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and 0 < st.st_size <= LIMIT, "invalid FPK output")
        special = {"manifest": 64 << 10, "app.tgz": 64 << 20}
        extra = ("wizard",)
        if certificate is not None:
            special.update(SIGNATURE_MEMBERS)
            extra += ("META-INF",)
        with tarfile.open(fileobj=f, mode="r:gz") as outer:
            controls = check_members(outer, top, special, extra)
        if certificate is not None:
            f.seek(0)
            digest = {}
            with tarfile.open(fileobj=f, mode="r:gz") as outer:
                for item in outer:
                    if item.isdir() or item.name.startswith("META-INF/"):
                        continue
                    with outer.extractfile(item) as member:
                        digest[item.name] = hashlib.file_digest(member, "sha256").hexdigest()
            verify_signature(controls, digest, certificate)
        checksum = hashlib.md5(controls["app.tgz"], usedforsecurity=False).hexdigest()
        manifest(controls["manifest"], lock["version"], checksum)
        with tarfile.open(fileobj=io.BytesIO(controls["app.tgz"]), mode="r:gz") as inner:
            # Some stock layouts also carry the two metadata files inside
            # app.tgz. Never accept a partial or divergent second copy.
            for index, item in enumerate(inner):
                need(index <= len(app) * 4 + 16 and item.offset_data + item.size <= LIMIT,
                     "oversized fnOS application archive")
                if item.name == "config" or item.name.startswith("config/"):
                    app.update({name: top[name] for name in ("config/privilege", "config/resource")})
                    break
            check_members(inner, app, {}, application=True)
        f.seek(0)
        digest = hashlib.file_digest(f, "sha256").hexdigest()
        stamp = project["custody"]["stamp"]
        need(stamp(os.fstat(f.fileno())) == stamp(st) == stamp(path.lstat()), "FPK changed during readback")
        return digest


publish = project["publish"]


def private_parent(output, icons, fnpack, approved_lock, reviewed_preview=None):
    # Rebuilds use a new destination, never the reviewed project, tool,
    # checkout, or an earlier set of FPK outputs as their working area.
    custody = project["custody"]
    parts = custody["components"](str(output))
    inputs = icons.resolve(strict=True)
    if approved_lock is not None and reviewed_preview is None:
        inputs = inputs.parent
    parent = output.parent
    need(len(parts) > 1 and not output.is_relative_to(ROOT)
         and not output.is_relative_to(inputs)
         and (fnpack is None or (not fnpack.resolve().is_relative_to(output)
                                 and not output.is_relative_to(fnpack.resolve()))), "choose a separate new output directory")
    with ExitStack() as stack:
        edges = []
        fd = custody["held_path"](stack, parts[:-1], os.geteuid(), edges)
        info = os.fstat(fd)
        need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700
             and parent.resolve(strict=True) == parent, "use an owned 0700 output parent")
        need(not {"fnos.json", "Happy.lock.json"}.intersection(os.listdir(fd)),
             "output must not modify an existing handoff or stage")
        custody["unchanged"](edges)
        return info.st_dev, info.st_ino, custody["fd_mount_id"](fd)


def received_product(native, cohort, source, bundle, sha256, version, pins, work):
    # Never resolve path/sourcePath from a producer's inventory. Only the
    # four fixed local files and the independently approved checkout matter.
    root, inventory_pin, product_pin = pins
    evidence = root/"native-evidence"/("happy-"+version)
    directories = (root, evidence.parent, evidence)
    files = (bundle, *(evidence/("amd64-"+role+".json") for role in ("inventory", "product", "helper")))
    need(all(re.fullmatch("[a-f0-9]{64}", pin) for pin in (sha256, inventory_pin, product_pin)),
         "expected approved archive, inventory and Happy digests")

    def snapshot():
        observed = {}
        for path in (*directories, *files):
            info = path.lstat()
            valid = (stat.S_ISDIR(info.st_mode) if path in directories else
                     stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                     0 < info.st_size <= (LIMIT if path == bundle else 16 << 20))
            need(valid and not info.st_mode & 0o022 and path.resolve(strict=True) == path,
                 "unsafe native cache member")
            observed[path] = project["custody"]["stamp"](info)
        return observed

    initial = snapshot()

    def stable():
        need(snapshot() == initial, "native cache changed; publication refused")

    row = dict(platform="linux", architecture="amd64", path=str(bundle), sha256=sha256,
               nativeInventorySHA256=inventory_pin)
    proof = cohort["artifact"](row, source["sourceCommit"], source["sourceTree"], product_pin, None)
    need(proof["_linuxShared"][0] == source["sourceDateEpoch"], "native epoch differs from checkout")
    stable()
    offline = dict(GOPROXY="off", GONOPROXY="none", GOENV="off", GOFLAGS="", GOWORK="off", GOTELEMETRY="off")
    saved = {k: os.environ.get(k) for k in offline}
    try:
        os.environ.update(offline)
        with tarfile.open(bundle, "r:gz") as archive:
            for kind, name, expected in (("product", "happy", product_pin),
                                         ("helper", "happy-native", proof["helperSHA256"])):
                # Make non-executable copies only for pinned Go version -m.
                path = work/name
                with cohort["select"](archive, name, 64 << 20) as member, path.open("xb") as output:
                    os.fchmod(output.fileno(), 0o600)
                    data = member.read((64 << 20)+1)
                    need(project["digest"](data) == expected and output.write(data) == len(data),
                         "native program differs")
                    del data
                compiler, settings = native["build_metadata"](path, "linux", "amd64", source, kind)
                record = native["closed_json"](evidence/("amd64-"+kind+".json"))
                need(compiler == record["goVersion"] and settings == record["buildSettings"]
                     and native["digest"](path) == expected, "compiled native role differs")
                path.unlink()
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
    stable()
    return {"sha256": product_pin}, stable


def local_review_inputs(native, version, bundle):
    # A local review or build must describe the same original program, evidence
    # and native archive through publication. No transferred paths are used.
    record = native["record_path"](ROOT, version, "amd64", "product")
    program = bundle.parent / ("happy-" + version + "-linux-amd64") / "happy"
    files = (bundle, program, record)

    def snapshot():
        observed = []
        for path in (*files, program.parent, record.parent, record.parent.parent):
            st = path.lstat()
            valid = (stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size > 0
                     if path in files else stat.S_ISDIR(st.st_mode))
            need(valid and not st.st_mode & 0o022 and path.resolve(strict=True) == path,
                 "expected private local native inputs")
            observed.append(project["custody"]["stamp"](st))
        return observed

    initial = snapshot()

    def stable():
        need(snapshot() == initial, "local native inputs changed; publication refused")

    return stable


def build(native_version, revision, sha256, version, icons, icon_sha256, large_icon_sha256, fnpack, *,
          approved_lock=None, output=None, received=None, stage_only=False, reviewed_preview=None,
          key=None):
    need(not stage_only or key is None, "signing material is not review material")
    need(key is None or fnpack is not None, "signing requires fnpack")
    if reviewed_preview is not None:
        need(not stage_only and output is not None and icons == reviewed_preview and approved_lock is not None
             and native_version == "v"+version, "reviewed preview requires its exact version, lock and a separate output")
        preview_roster(reviewed_preview)
    if stage_only:
        need(fnpack is None and output is not None and approved_lock is None,
             "staging requires explicit inputs and output, no fnpack or reviewed stage")
    else:
        need(fnpack is not None, "fnpack required for packaging")
    native = runpy.run_path(str(ROOT / "scripts/native-packages.py"))
    cohort = runpy.run_path(str(ROOT / "scripts/verify-platform-cohort.py"))
    project["metadata"](version)
    source = native["source_identity"](ROOT)
    need(source["sourceCommit"] == revision, "checkout must match requested full revision")
    packages = ROOT / "bin/packages" if received is None else received[0]
    bundle = packages / native["archive_names"](native_version)[1][0]
    need(packages.resolve(strict=True) == packages and not packages.stat().st_mode & 0o022,
         "expected private canonical native output directory")
    if received is None:
        stable = local_review_inputs(native, native_version, bundle)
        product = native["verified_program"](ROOT, native_version, "amd64", "product", source)
    else:
        need(output is not None and packages.is_absolute() and not packages.is_relative_to(ROOT)
             and not ROOT.is_relative_to(packages) and not output.is_relative_to(packages)
             and (fnpack is None or not fnpack.resolve().is_relative_to(packages)), "use separate cache, checkout, fnpack and output")
    destination = None
    if output is None:
        output = packages / f"happy-fnos-{native_version}-{version}"
    else:
        destination = private_parent(output, icons, fnpack, approved_lock, reviewed_preview)
    if os.path.lexists(output):
        raise FileExistsError("fnOS output already exists")
    with tempfile.TemporaryDirectory(prefix=".fnpack-", dir=output.parent) as temp:
        if received is not None:
            product, stable = received_product(native, cohort, source, bundle, sha256, native_version,
                                               received, Path(temp))
        stage = Path(temp) / "stage"
        lock = prepare(source, product, bundle, sha256, revision, version, icons,
                       icon_sha256, large_icon_sha256, stage)
        lock_bytes = (stage / "Happy.lock.json").read_bytes()
        if approved_lock is not None:
            need(lock_bytes == approved_lock and lock == json.loads(approved_lock, object_pairs_hook=project["unique"]),
                 "regenerated project differs from reviewed lock")
        need(native["source_identity"](ROOT) == source, "source changed before fnpack")
        stable()
        if stage_only:
            # No tool or signing configuration is required on the intake host.
            # The second host still regenerates all project bytes from source.
            need(private_parent(output, icons, None, None) == destination,
                 "private review parent changed before publication")
            need((stage / "Happy.lock.json").read_bytes() == lock_bytes, "project lock changed")
            details = {} if received is not None else {"nativeProductEvidenceSHA256": product["verificationSHA256"]}
            stable()
            publish(stage, output)
            return dict(status="review_required", **details, source=revision, tree=source["sourceTree"],
                        version=version, lockSHA256=project["digest"](lock_bytes),
                        nativeArchiveSHA256=sha256, happySHA256=product["sha256"])
        if reviewed_preview is not None:
            preview_roster(reviewed_preview)
        built = pack(fnpack, stage / "Happy") if key is None else pack(fnpack, stage / "Happy", key)
        certificate = None if key is None else read_certificate()
        digest = verify(built, lock, certificate)
        need((stage / "Happy.lock.json").read_bytes() == lock_bytes, "project lock changed")
        need(native["source_identity"](ROOT) == source, "source changed during fnpack")
        row = dict(platform="fnos", architecture="amd64", path=str(built), sha256=digest)
        cohort["artifact"](row, revision, source["sourceTree"], product["sha256"], None)
        pending = Path(temp) / "candidate"
        pending.mkdir(mode=0o700)
        # A signed package is a different artifact: the name says so and the
        # receipt carries the signer, so an unsigned build can never pass for it.
        path = pending / f"Happy-{version}-x86{'' if certificate is not None else '-unsigned'}.fpk"
        built.rename(path)
        path.chmod(0o600)
        row["path"] = str(output / path.name)
        result = dict(source=revision, tree=source["sourceTree"], binaries={"amd64": product["sha256"]},
                      artifacts=[row], fnpackSHA256=FNPACK, lockSHA256=project["digest"](lock_bytes),
                      nativeArchiveSHA256=sha256, version=version, signed=certificate is not None,
                      **({} if certificate is None else {"certificateSHA256": certificate_digest(certificate)}))
        receipt = (json.dumps(result, sort_keys=True, indent=2)+"\n").encode()
        for sidecar, raw in ((pending/"Happy.lock.json", lock_bytes), (pending/"fnos.json", receipt)):
            with sidecar.open("xb") as file:
                os.fchmod(file.fileno(), 0o600)
                file.write(raw)
            need(sidecar.read_bytes() == raw, "fnOS sidecar readback differs")
        need(cohort["sha"](path) == digest, "FPK changed before publication")
        if destination is not None:
            need(private_parent(output, icons, fnpack, approved_lock, reviewed_preview) == destination,
                 "private output parent changed before publication")
        stable()
        publish(pending, output)
    return result


PREVIEW_FILES = {"Happy.lock.json", "amd64-review.json", "arm64-review.json",
                 "ICON.PNG", "ICON_256.PNG", "PACKAGE_ICON.PNG", "PACKAGE_ICON_256.PNG"}


def preview_roster(directory):
    base = directory.lstat()
    need(stat.S_ISDIR(base.st_mode) and stat.S_IMODE(base.st_mode) == 0o700
         and base.st_uid == os.geteuid() and set(os.listdir(directory)) == PREVIEW_FILES,
         "expected an original private NAS preview review directory")
    stamp = project["custody"]["stamp"]
    members = {}
    for name in PREVIEW_FILES:
        info = (directory/name).lstat()
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
             and not info.st_mode & 0o022, "unsafe NAS preview review member")
        members[name] = stamp(info)
    return stamp(base), members


def reviewed_inputs(directory, pin, fnpack, *, preview=False):
    need(directory.is_absolute() and directory.resolve(strict=True) == directory
         and not directory.is_relative_to(ROOT) and not ROOT.is_relative_to(directory)
         and not fnpack.is_relative_to(directory) and not directory.stat().st_mode & 0o022,
         "expected private canonical stage outside the checkout")
    need(re.fullmatch("[a-f0-9]{64}", pin), "expected independent lock SHA-256")
    frozen = preview_roster(directory) if preview else None
    raw = project["reviewed"](directory/"Happy.lock.json", pin, 4 << 20)
    lock = json.loads(raw, object_pairs_hook=project["unique"])
    need(lock["format"] == "happy-fnos-project-v1", "unexpected fnOS project format")
    icons = directory if preview else directory/"Happy"
    if preview:
        project["metadata"](lock["version"])
        for name in project["ICONS"]:
            origin = project["reviewed"](icons/name, lock["members"][name]["sha256"], project["ICON_LIMIT"])
            project["check_icon"](name, origin)
        need(directory.resolve(strict=True) == directory and preview_roster(directory) == frozen,
             "NAS preview review inputs changed")
    need(icons.resolve(strict=True) == icons and icons.is_dir(), "expected original icon directory")
    # No callbacks, executables or local configuration are copied from the
    # external tree. The clean build must reproduce every approved member.
    return dict(revision=lock["sourceCommit"], sha256=lock["archiveSHA256"], version=lock["version"],
                icons=icons, icon_sha256=lock["members"]["ICON.PNG"]["sha256"],
                large_icon_sha256=lock["members"]["ICON_256.PNG"]["sha256"], approved_lock=raw)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
        epilog="Supply the six explicit release inputs OR a reviewed stage and independent lock pin.")
    manual = ("revision", "sha256", "version", "icons", "icon-sha256", "large-icon-sha256")
    once = project["custody"]["StoreOnce"]
    parser.add_argument("--native-version", required=True, action=once)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--fnpack", action=once, type=Path)
    parser.add_argument("--key", action=once, type=Path,
                        help="developer private key file; signs the package with the approved certificate")
    mode.add_argument("--stage-only", action=once, nargs=0,
                      help="verify local or transferred native inputs and publish only a project for review")
    for key in manual:
        parser.add_argument("--" + key, action=once, type=Path if key == "icons" else str)
    parser.add_argument("--output", action=once, type=Path,
                        help="new absolute directory under an owned 0700 parent outside the checkout "
                             "and inputs; defaults to the versioned bin/packages directory")
    reviewed = parser.add_mutually_exclusive_group()
    reviewed.add_argument("--reviewed-stage", action=once, type=Path, help="private stage-project.py output directory")
    reviewed.add_argument("--reviewed-preview", action=once, type=Path, help="original flat review-release-nas.py output")
    parser.add_argument("--lock-sha256", action=once, help="independently approved Happy.lock.json digest")
    parser.add_argument("--native-archives", action=once, type=Path, help="transferred Linux amd64 archive and evidence")
    parser.add_argument("--native-inventory-sha256", action=once)
    parser.add_argument("--native-product-sha256", action=once)
    args = parser.parse_args(argv)
    values = {k.replace("-", "_"): getattr(args, k.replace("-", "_")) for k in manual}
    review_directory = args.reviewed_stage or args.reviewed_preview
    try:
        if args.stage_only is not None:
            if review_directory is not None or args.lock_sha256 is not None or args.output is None:
                parser.error("--stage-only requires --output and explicit inputs, no reviewed stage")
            values["stage_only"] = True
        if review_directory is not None or args.lock_sha256 is not None:
            if review_directory is None or args.lock_sha256 is None or any(v is not None for v in values.values()):
                parser.error("use a reviewed stage or preview with --lock-sha256 and without explicit release inputs")
            if args.reviewed_preview is not None and args.output is None:
                parser.error("--reviewed-preview requires a separate explicit --output")
            values = reviewed_inputs(review_directory, args.lock_sha256, args.fnpack,
                                     preview=args.reviewed_preview is not None)
            if args.reviewed_preview is not None:
                need(args.native_version == "v"+values["version"], "preview label differs from approved project version")
                values["reviewed_preview"] = args.reviewed_preview
        elif any(v is None for v in values.values()):
            parser.error("supply --revision --sha256 --version --icons --icon-sha256 --large-icon-sha256")
        received = (args.native_archives, args.native_inventory_sha256, args.native_product_sha256)
        if any(item is not None for item in received):
            if args.output is None or any(item is None for item in received):
                parser.error("use --native-archives, --native-inventory-sha256 and --native-product-sha256 with --output")
            values["received"] = received
        if args.key is not None and args.fnpack is None:
            parser.error("signing requires --fnpack")
        print(json.dumps(build(native_version=args.native_version, fnpack=args.fnpack, output=args.output, **values,
                               key=args.key), sort_keys=True))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, tarfile.TarError, EOFError,
            RecursionError, subprocess.SubprocessError) as error:
        parser.exit(1, f"fnOS build failed: {error}\n")


if __name__ == "__main__":
    main()
