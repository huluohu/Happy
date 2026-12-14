#!/usr/bin/env python3
"""Build both OpenWrt 25.12 APKs and optionally the 24.10 x86-64 and/or ARM64 feeds from one verified Linux pair."""
import argparse
import ctypes
from contextlib import ExitStack
import hashlib
import importlib.util
import os
import re
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


staged = load("openwrt_staged", HERE / "prepare-package-input.py")
native = load("openwrt_native", ROOT / "scripts/native-packages.py")
apk = load("openwrt_apk", HERE / "build-signed-apk.py")


def trusted_public(path, digest):
    native.require(path == path.resolve(strict=True) and path.suffix in {".pem", ".pub"} and
                   [p for p in path.parent.iterdir() if p.suffix in {".pem", ".pub"}] == [path],
                   "Use a dedicated trust directory containing one reviewed public key")
    data = apk.STAGE.read_input(path, 1 << 16)
    native.require(hashlib.sha256(data).hexdigest() == digest, "Operator public key digest differs")
    return data


class BuiltPair(dict):
    """Keep the original receipt mapping; pins describe only our verified bytes."""
    def __init__(self, receipt, apk_pin, ipk_pin):
        super().__init__(receipt)
        self.apk_pin = apk_pin
        self.ipk_pin = ipk_pin


def outside_release(output, original, scratch=None):
    """Recognize closed release footprints by names/types only, never as approval."""
    parent = output.parent
    native.require(parent.resolve(strict=True) == parent and os.path.samestat(original, parent.stat()),
                   "Output parent changed")
    labels = tuple(apk.APK_ARCH.values())

    def layout(folder, limit):
        items = {}
        with os.scandir(folder) as entries:
            for entry in entries:
                # Only our private staging child disappears on return.
                if scratch is not None and folder == parent and entry.name == scratch.name:
                    continue
                if len(items) == limit:
                    return {}
                items[entry.name] = ("file" if entry.is_file(follow_symlinks=False) else
                                     "dir" if entry.is_dir(follow_symlinks=False) else "other")
        return items

    def version(entries, label):
        suffix = "-" + label + ".apk"
        for name, kind in entries.items():
            if kind == "file" and name.startswith("happy-") and name.endswith(suffix):
                value = name[6:-len(suffix)]
                if apk.VERSION.fullmatch(value):
                    return value

    def retained(folder):
        entries = layout(folder, 4)
        if entries.get("openwrt-pair.json") == "file":
            if entries.get("opkg-24.10") == "dir":
                del entries["opkg-24.10"]
            if len(entries) != 3:
                return False
            versions = [version(entries, cpu) for cpu in labels]
        elif entries == dict.fromkeys(labels, "dir"):
            versions = []
            for cpu in labels:
                leg = layout(folder/cpu, 2)
                if leg.get("packages.adb") != "file":
                    return False
                versions.append(version(leg, cpu))
        else:
            return False
        return versions[0] is not None and versions[0] == versions[1]

    # A closed pair contains files and optionally one opkg subtree. Only
    # these relative positions can be an ancestor with an intact footprint.
    candidates = [parent]
    if parent.name in labels:
        candidates.append(parent.parent)
    if candidates[-1].name == "opkg-24.10":
        candidates.append(candidates[-1].parent)
    native.require(not any(retained(folder) for folder in candidates),
                   "Choose an output outside retained OpenWrt APK pairs and repositories")


def publish(ready, output, parent, members, pins, rename):
    """The caller has verified both packages. Expose no intermediate directory."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(output.parent, flags)
    try:
        now = os.fstat(fd)
        native.require(os.path.samestat(parent, now) and stat.S_IMODE(now.st_mode) == 0o700
                       and now.st_uid == os.geteuid() and output.parent.resolve(strict=True) == output.parent,
                       "Output parent changed")
        for folder, names in members.items():
            info = folder.lstat()
            pins.setdefault(folder, apk.STAGE.input_stamp(info))
            native.require(folder.resolve(strict=True) == folder and stat.S_ISDIR(info.st_mode)
                           and stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.geteuid()
                           and {p.name for p in folder.iterdir()} == names, "Unexpected pair directory")
            for name in names:
                path = folder / name
                if path not in members:
                    entry = path.lstat()
                    native.require(stat.S_ISREG(entry.st_mode) and entry.st_nlink == 1
                                   and entry.st_uid == os.geteuid(), "Unexpected pair file")
            directory = os.open(folder, flags)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        native.require(os.path.samestat(parent, output.parent.stat()) and
                       all(apk.STAGE.input_stamp(path.lstat()) == stamp for path, stamp in pins.items()),
                       "Output parent or staged pair changed")
        directory = os.open(ready, flags)
        try:
            native.require(apk.STAGE.input_stamp(os.fstat(directory)) == pins[ready], "Pair root changed")
            outside_release(output, parent, ready.parent)
            if rename(fd, os.fsencode(ready.relative_to(output.parent)), fd, os.fsencode(output.name), 1):
                raise OSError(ctypes.get_errno(), "Cannot publish APK pair")
            os.fsync(fd)
            # rename updates the root ctime. Keep that directory open and
            # require every descendant (including both receipts) unchanged.
            for path, stamp in pins.items():
                if path != ready:
                    current = (os.stat(path.relative_to(ready), dir_fd=directory, follow_symlinks=False)
                               if ready in path.parents else path.lstat())
                    native.require(apk.STAGE.input_stamp(current) == stamp, "Published pair member changed")
            root = os.fstat(directory)
            native.require(apk.STAGE.input_stamp(root)[:-1] == pins[ready][:-1] and
                           os.path.samestat(root, output.lstat()) and output.parent.resolve(strict=True) == output.parent
                           and os.path.samestat(parent, output.parent.stat()), "Published pair changed")
        finally:
            os.close(directory)
    finally:
        os.close(fd)


def build(*, native_version, version, revision, amd64_host, arm64_host, amd64_sha256, arm64_sha256,
          signing_key, public_key, public_key_sha256, output, ipk_host=None,
          ipk_signing_key=None, ipk_public_key=None, ipk_public_key_sha256=None, ipk_target=None,
          ipk_amd64_host=None, ipk_arm64_host=None, relocated_product_pins=None, fresh=None):
    if os.path.lexists(output):
        raise FileExistsError("Output already exists")
    info = output.parent.stat()
    native.require(output.is_absolute() and output.parent.resolve(strict=True) == output.parent and
                   stat.S_IMODE(info.st_mode) == 0o700 and info.st_uid == os.geteuid(),
                   "Use a new output directory under a private canonical 0700 parent")
    outside_release(output, info)
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    native.require(sys.platform == "linux" and rename is not None, "Linux atomic no-replace rename required")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    native.require(apk.VERSION.fullmatch(version), "Expected OpenWrt package version X.Y.Z-rN")
    approved = {"amd64": amd64_sha256, "arm64": arm64_sha256}
    native.require(all(apk.STAGE.SHA256.fullmatch(pin) for pin in approved.values())
                   and amd64_sha256 != arm64_sha256, "Expected distinct approved native ELF SHA-256 values")
    # The 25.12 receiver requires separate ImageBuilders. Check the actual
    # directories before reading build records or handing either target to a signer.
    native.require(not amd64_host.samefile(arm64_host), "Use distinct 25.12 ImageBuilder hosts")
    source = native.source_identity(ROOT)
    native.require(source["sourceCommit"] == revision, "Checkout differs from the approved revision")
    hosts = {"amd64": amd64_host, "arm64": arm64_host}
    # Require both matching product records before either signing request.
    native.require(fresh is None or fresh.source == source, "Staging checkout differs")
    inputs = fresh or native.OpenWrtProducts(ROOT, native_version, source, relocated_product_pins)
    products = {arch: inputs.product(arch) for arch in hosts}
    for arch, product in products.items():
        native.require(product["sha256"] == approved[arch], arch + " product differs from approved ELF digest")
    # Go provenance alone does not establish a static OpenWrt load image.
    # Check both targets before opening a signer. Each build checks its own
    # tools and exact payload again, rather than reusing this earlier read.
    for arch, host in hosts.items():
        apk.packaging_tools(host)
        apk.approved_payload(Path(products[arch]["path"]), approved[arch], "linux-" + arch)
    feed_inputs = (ipk_host, ipk_signing_key, ipk_public_key, ipk_public_key_sha256)
    rows, pins = [], {}
    ipk = dual = None
    if ipk_amd64_host is not None or ipk_arm64_host is not None:
        native.require(ipk_host is None and ipk_target is None and ipk_amd64_host and ipk_arm64_host
                       and all(feed_inputs[1:]), "Choose one IPK host or two explicit hosts with all trust inputs")
        native.require(len({amd64_host, arm64_host, ipk_amd64_host, ipk_arm64_host}) == 4
                       and len({signing_key, ipk_signing_key, public_key, ipk_public_key}) == 4
                       and public_key_sha256 != ipk_public_key_sha256,
                       "Separate the APK and IPK hosts and signing identities")
        dual = load("openwrt_ipks", HERE / "build-native-ipks.py")
        # Keep both signer paths private and stable. The existing single-leg
        # builders alone read the private material and verify each signature.
        for key in (signing_key, ipk_signing_key):
            entry = key.lstat()
            native.require(key == key.resolve(strict=True) and stat.S_ISREG(entry.st_mode)
                           and entry.st_nlink == 1 and entry.st_uid == os.geteuid()
                           and stat.S_IMODE(entry.st_mode) == 0o600 and 0 < entry.st_size <= 65536,
                           "Expected two private signing files")
            pins[key] = apk.STAGE.input_stamp(entry)
        for host in (ipk_amd64_host, ipk_arm64_host):
            tool = dual.ipk.host_usign(host)
            pins[tool] = apk.STAGE.input_stamp(tool.lstat())
        for key in (public_key, ipk_public_key):
            pins[key] = apk.STAGE.input_stamp(key.lstat())
        feed_args = dict(version=version, revision=revision, amd64_host=ipk_amd64_host, arm64_host=ipk_arm64_host,
                         amd64_sha256=amd64_sha256, arm64_sha256=arm64_sha256, public_key=ipk_public_key,
                         public_key_sha256=ipk_public_key_sha256)
    elif ipk_target is not None or any(value is not None for value in feed_inputs):
        native.require(all(feed_inputs), "Provide all four IPK feed options together")
        ipk = load("openwrt_opkg", HERE / "build-signed-ipk-feed.py")
        if ipk_target is None:
            ipk_target = ipk.TARGET
        label = ipk.opkg_arch(ipk_target)
        feed_arch = ipk_target.removeprefix("linux-")
        ipk.host_usign(ipk_host)
        feed_public = ipk.STAGE.read_input(ipk_public_key, 4096)
        native.require(hashlib.sha256(feed_public).hexdigest() == ipk_public_key_sha256,
                       "IPK operator public key digest differs")
    public = trusted_public(public_key, public_key_sha256)
    native.require(os.path.samestat(info, output.parent.stat()), "Output parent changed")
    with ExitStack() as scope:
        scope.enter_context(apk.source_notices(revision))
        # The optional feed loads its own copy of the packaging module.
        # Keep its local verification in the same approved source scope.
        if dual or ipk:
            feed_module = dual.ipk if dual else ipk
            scope.enter_context(feed_module.APK.source_notices(revision))
        outside_release(output, info)
        tmp = scope.enter_context(tempfile.TemporaryDirectory(prefix=".happy-apks-", dir=output.parent))
        work = Path(tmp)
        ready = work / "pair"
        ready.mkdir(mode=0o700)
        members = {}
        if dual:
            feed = ready / "opkg-24.10"
            # The standalone pair builder publishes only into our private
            # scratch. Its own receipt stays relative and independently verifiable.
            outside_release(output, info, work)
            inputs.check()
            feed_pin = dual.build(**feed_args, native_version=native_version,
                                  relocated_product_pins=relocated_product_pins, fresh=fresh,
                                  signing_key=ipk_signing_key, output=feed)
            members[feed] = {"openwrt-ipk-pair.json", "x86_64", "aarch64_generic"}
            for label in ("x86_64", "aarch64_generic"):
                members[feed/label] = {f"happy_{version}_{label}.ipk", "Packages.gz", "Packages.sig", "manifest.json"}
            for folder, names in members.items():
                pins[folder] = apk.STAGE.input_stamp(folder.lstat())
                for name in names:
                    entry = folder / name
                    pins[entry] = apk.STAGE.input_stamp(entry.lstat())
        pinned = work / "operator.pem"
        pinned.write_bytes(public)
        for arch, host in hosts.items():
            product = products[arch]
            name = f"happy-{version}-{apk.APK_ARCH['linux-' + arch]}.apk"
            outside_release(output, info, work)
            inputs.check()
            digest = apk.build(Path(product["path"]), approved[arch], version, host,
                               signing_key, pinned, ready / name, "linux-" + arch)
            pins[ready / name] = apk.STAGE.input_stamp((ready / name).lstat())
            rows.append(dict(platform="openwrt", architecture=arch, path=str(output / name),
                             sha256=digest, key=str(public_key), key_sha256=public_key_sha256))
        if ipk:
            program = products[feed_arch]
            feed = ready / "opkg-24.10"
            opkg_pub = work / "opkg.pub"
            opkg_pub.write_bytes(feed_public)
            outside_release(output, info, work)
            inputs.check()
            package_hash = ipk.build(Path(program["path"]), approved[feed_arch], version,
                                     ipk_host, ipk_signing_key, opkg_pub, feed, ipk_target)
            for entry in feed.iterdir():
                pins[entry] = apk.STAGE.input_stamp(entry.lstat())
        receipt = dict(source=revision, tree=source["sourceTree"], artifacts=rows,
                       binaries={arch: product["sha256"] for arch, product in products.items()})
        native.require(native.source_identity(ROOT) == source, "Source changed during OpenWrt build")
        trusted_public(public_key, public_key_sha256)
        for arch, product in products.items():
            record = native.record_path(ROOT, native_version, arch, "product")
            native.require(native.digest(Path(product["path"])) == product["sha256"] and
                           native.digest(record) == product["verificationSHA256"],
                           "Native product or build evidence changed during pair assembly")
        for row in rows:
            native.require(native.digest(ready / Path(row["path"]).name) == row["sha256"],
                           "APK changed during pair assembly")
        if ipk:
            checked = ipk.verify(feed, ipk_host, ipk_public_key, ipk_public_key_sha256, target=ipk_target)
            filename = f"happy_{version}_{label}.ipk"
            native.require(checked["package"] == filename and checked["packageSha256"] == package_hash
                           and checked["binarySha256"] == program["sha256"],
                           "Signed IPK selection differs from the selected native product")
        record = ready / "openwrt-pair.json"
        data = native.json_bytes(receipt)
        with record.open("xb") as stream:
            # Match both builder-owned APKs and the private cohort handoff
            # independently of the caller's umask. Never reopen an old name.
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            pins[record] = apk.STAGE.input_stamp(os.fstat(stream.fileno()))
        native.require(record.read_bytes() == data, "Staged pair receipt differs")
        names = {Path(row["path"]).name for row in rows} | {record.name}
        if dual:
            native.require(dual.verify(**feed_args, pair=feed, tree=source["sourceTree"],
                                       receipt_sha256=feed_pin) == feed_pin, "IPK pair differs from APK release")
            names.add(feed.name)
        elif ipk:
            names.add(feed.name)
            members[feed] = {filename, "Packages.gz", "Packages.sig", "manifest.json"}
        members[ready] = names
        if fresh is not None:
            fresh.check(final=True)
        inputs.check()
        publish(ready, output, info, members, pins, rename)
    return BuiltPair(receipt, hashlib.sha256(data).hexdigest(), feed_pin if dual else None)


def nonempty(value):
    if not value:
        raise argparse.ArgumentTypeError("expected a nonempty input")
    return value


def verify(args, *, observed=None, apks_only=False):
    """Verify the selected exact layout; producer paths are labels, never inputs."""
    root = args.pair
    hosts = dict(amd64=args.amd64_host, arm64=args.arm64_host)
    binaries = dict(amd64=args.amd64_binary, arm64=args.arm64_binary)
    approved = dict(amd64=args.amd64_sha256, arm64=args.arm64_sha256)
    stage = apk.STAGE
    # The APK-only path cannot delegate any source or ELF checks to the IPK reader.
    native.require(all(re.fullmatch("[a-f0-9]{40}", v) for v in (args.revision, args.tree))
                   and apk.VERSION.fullmatch(args.version) and stage.SHA256.fullmatch(args.receipt_sha256)
                   and stage.SHA256.fullmatch(args.public_key_sha256)
                   and all(stage.SHA256.fullmatch(v) for v in approved.values())
                   and args.amd64_sha256 != args.arm64_sha256 and len(set(hosts.values())) == 2,
                   "Expected distinct approved programs, hosts and complete source identity")
    if not apks_only:
        native.require(args.public_key_sha256 != args.ipk_public_key_sha256
                       and len({*hosts.values(), args.ipk_amd64_host, args.ipk_arm64_host}) == 4,
                       "Expected distinct operator keys and four independent target hosts")
    pins = []

    def pin(path, folder=False):
        info = path.lstat()
        native.require(path.resolve(strict=True) == path and
                       (stat.S_ISDIR(info.st_mode) if folder else stat.S_ISREG(info.st_mode) and info.st_nlink == 1),
                       "Non-canonical or aliased release member")
        pins.append((path, stage.input_stamp(info)))

    pin(root, True)
    record = root/"openwrt-pair.json"
    feed = root/"opkg-24.10"
    names = {arch: f"happy-{args.version}-{apk.APK_ARCH['linux-'+arch]}.apk" for arch in hosts}
    members = {record.name, *names.values()}
    if not apks_only:
        members.add(feed.name)
    native.require({p.name for p in root.iterdir()} == members, "Unexpected release layout")
    pin(record)
    raw = stage.read_input(record, 32768, observed=pins)
    native.require(hashlib.sha256(raw).hexdigest() == args.receipt_sha256, "APK receipt differs")
    receipt = native.parse_closed_json(raw)
    rows = receipt.get("artifacts") if type(receipt) is dict else None
    native.require(type(rows) is list and len(rows) == 2 and all(type(r) is dict for r in rows),
                   "Missing APK records")
    pin(args.public_key)
    expected = []
    for (arch, host), row in zip(hosts.items(), rows):
        name = names[arch]
        pin(root/name)
        pin(host/"bin/apk")
        pin(binaries[arch])
        native.require(all(type(row.get(k)) is str and "\\0" not in row[k] for k in ("path", "key", "sha256"))
                       and stage.SHA256.fullmatch(row["sha256"]), "Invalid APK receipt fields")
        path, key = Path(row["path"]), Path(row["key"])
        native.require(path.is_absolute() and path.name == name and key.is_absolute()
                       and key.suffix in (".pub", ".pem") and ".." not in path.parts + key.parts and
                       path.parent == Path(rows[0]["path"]).parent and row["key"] == rows[0]["key"],
                       "Inconsistent original release labels")
        expected.append(dict(platform="openwrt", architecture=arch, path=str(path), sha256=row["sha256"],
                             key=str(key), key_sha256=args.public_key_sha256))
    native.require(native.json_bytes(dict(source=args.revision, tree=args.tree, artifacts=expected,
                                          binaries=approved)) == raw, "APK release differs")
    ipk_pin = None
    if not apks_only:
        dual = load("openwrt_ipks", HERE / "build-native-ipks.py")
        ipk_pin = dual.verify(pair=feed, receipt_sha256=args.ipk_receipt_sha256, revision=args.revision,
                              tree=args.tree, version=args.version, amd64_host=args.ipk_amd64_host,
                              arm64_host=args.ipk_arm64_host, amd64_sha256=args.amd64_sha256,
                              arm64_sha256=args.arm64_sha256, public_key=args.ipk_public_key,
                              public_key_sha256=args.ipk_public_key_sha256, observed=pins)
    for row in expected:
        arch = row["architecture"]
        apk.verify_local_apk(argparse.Namespace(
            apk=root/names[arch], imagebuilder_host=hosts[arch], apk_sha256=row["sha256"],
            public_key=args.public_key, public_key_sha256=args.public_key_sha256,
            version=args.version, target="linux-"+arch, binary=binaries[arch], sha256=approved[arch]))
    native.require(all(path.resolve(strict=True) == path and stage.input_stamp(path.lstat()) == stamp
                       for path, stamp in pins), "Release or trust inputs changed")
    if observed is not None:
        held, rows_out = observed
        held.update(pins)
        rows_out.extend(expected)
    return args.receipt_sha256, ipk_pin


def build_indexes(args, *, apks_only=False):
    """Create two private, independently verified, single-package repositories."""
    stage = apk.STAGE
    output = args.output
    parent = output.parent.stat()
    native.require(output.is_absolute() and output.name not in ("", ".", "..") and not os.path.lexists(output)
                   and output.parent.resolve(strict=True) == output.parent and parent.st_uid == os.geteuid()
                   and stat.S_IMODE(parent.st_mode) == 0o700 and args.pair not in output.parents,
                   "Expected new separate destination under private directory")
    outside_release(output, parent)
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    native.require(sys.platform == "linux" and rename is not None, "Linux no-replace required")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    signing = args.index_signing_key
    info = signing.lstat()
    native.require(signing.resolve(strict=True) == signing and stat.S_ISREG(info.st_mode)
                   and info.st_nlink == 1 and info.st_uid == os.geteuid() and 0 < info.st_size <= 65536
                   and stat.S_IMODE(info.st_mode) == 0o600
                   and signing not in (args.index_public_key, args.public_key, args.ipk_public_key,
                                       args.amd64_binary, args.arm64_binary)
                   and all(root not in signing.parents for root in
                           (args.pair, args.amd64_host, args.arm64_host, args.ipk_amd64_host, args.ipk_arm64_host)),
                   "Expected explicit private operator path")
    pins = {signing: stage.input_stamp(info)}
    index_key = args.index_public_key
    index_info = index_key.lstat()
    pins[index_key] = stage.input_stamp(index_info)
    native.require(index_key.resolve(strict=True) == index_key and stat.S_ISREG(index_info.st_mode)
                   and index_info.st_nlink == 1
                   and hashlib.sha256(stage.read_input(index_key, 65536)).hexdigest() == args.index_public_key_sha256
                   and args.index_public_key_sha256 not in (args.public_key_sha256, args.ipk_public_key_sha256),
                   "Separate reviewed index key required")
    rows = []
    verify(args, observed=(pins, rows), apks_only=apks_only)

    def stable():
        native.require(all(path.resolve(strict=True) == path and stage.input_stamp(path.lstat()) == stamp
                           for path, stamp in pins.items()), "Repository material changed")

    spec = INDEX_SPEC
    hashes = {}
    outside_release(output, parent)
    with tempfile.TemporaryDirectory(prefix=".happy-indexes-", dir=output.parent) as temp:
        scratch = Path(temp)
        ready, keys = scratch/"repos", scratch/"keys"
        ready.mkdir(mode=0o700)
        keys.mkdir(mode=0o700)
        public = stage.read_input(args.public_key, 65536)
        native.require(hashlib.sha256(public).hexdigest() == args.public_key_sha256, "APK trust changed")
        (keys/"operator.pem").write_bytes(public)
        members = {ready: set()}
        for row in rows:
            arch = row["architecture"]
            target = "linux-"+arch
            label = apk.APK_ARCH[target]
            host = getattr(args, arch+"_host")
            folder = ready/label
            folder.mkdir(mode=0o700)
            members[ready].add(label)
            package = folder/Path(row["path"]).name
            index = folder/"packages.adb"
            members[folder] = {package.name, index.name}
            data = stage.read_input(args.pair/package.name, apk.MAX_APK)
            native.require(hashlib.sha256(data).hexdigest() == row["sha256"], "APK changed")
            with package.open("xb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
                pins[package] = stage.input_stamp(os.fstat(stream.fileno()))
            del data
            env = {"PATH": str(host/"bin")+":/usr/bin:/bin", "STAGING_DIR_HOST": str(host),
                   "HOME": temp, "LANG": "C", "TZ": "UTC", "SOURCE_DATE_EPOCH": "0"}
            stable()
            native.require(native.digest(package) == row["sha256"], "Staged APK differs")
            # The operator's local apk alone opens the explicit signing path.
            outside_release(output, parent, scratch)
            subprocess.run([str(host/"bin/apk"), "--no-network", "--no-cache", "--no-logfile",
                            "--repositories-file", "/dev/null", "--keys-dir", str(keys), "mkndx",
                            "--hash", "sha256", "--pkgname-spec", spec, "--sign-key", str(signing),
                            "--output", str(index), str(package)], env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=120)
            pins[index] = stage.input_stamp(index.lstat())
            stable()
            digest = hashlib.sha256(stage.read_input(index, 8 << 20)).hexdigest()
            apk.verify_repository_apk(argparse.Namespace(
                imagebuilder_host=host, version=args.version, target=target,
                apk=package, apk_sha256=row["sha256"], binary=getattr(args, arch+"_binary"),
                sha256=getattr(args, arch+"_sha256"), public_key=args.public_key,
                public_key_sha256=args.public_key_sha256, index=index, index_sha256=digest,
                index_public_key=index_key, index_public_key_sha256=args.index_public_key_sha256),
                exact_spec=spec)
            with index.open("rb") as stream:
                os.fsync(stream.fileno())
            hashes[label] = digest
        stable()
        publish(ready, output, parent, members, pins, rename)
    return hashes


INDEX_SPEC = "${name}-${version}-${arch}.apk"


def verify_indexes(args, *, apks_only):
    """Read only the two single-package repositories produced for this exact APK pair."""
    digests = {"amd64": args.amd64_index_sha256, "arm64": args.arm64_index_sha256}
    root = args.repositories
    stage = apk.STAGE
    native.require(all(stage.SHA256.fullmatch(v) for v in (*digests.values(), args.index_public_key_sha256))
                   and len(set(digests.values())) == 2
                   and args.index_public_key_sha256 not in (args.public_key_sha256, args.ipk_public_key_sha256)
                   and root != args.pair and root not in args.pair.parents and args.pair not in root.parents,
                   "Independent index approvals and separate package and repository directories required")
    pins, rows = {}, []
    receipt, ipk_pin = verify(args, observed=(pins, rows), apks_only=apks_only)

    def hold(path, *, directory=False):
        info = path.lstat()
        native.require(path.resolve(strict=True) == path and path not in pins
                       and (stat.S_ISDIR(info.st_mode) if directory else
                            stat.S_ISREG(info.st_mode) and info.st_nlink == 1),
                       "Unexpected repository path or duplicate input")
        pins[path] = stage.input_stamp(info)

    def stable():
        native.require(all(path.resolve(strict=True) == path and stage.input_stamp(path.lstat()) == stamp
                           for path, stamp in pins.items()), "Pair or retained repository changed")

    hold(args.index_public_key)
    hold(root, directory=True)
    native.require({p.name for p in root.iterdir()} == {apk.APK_ARCH["linux-"+arch] for arch in digests},
                   "Expected exactly two architecture repositories")
    checks = {}
    for row in rows:
        arch = row["architecture"]
        target = "linux-" + arch
        label = apk.APK_ARCH[target]
        folder = root/label
        hold(folder, directory=True)
        name = Path(row["path"]).name
        native.require({p.name for p in folder.iterdir()} == {name, "packages.adb"},
                       "Expected one retained package and index")
        hold(folder/name)
        hold(folder/"packages.adb")
        checks[label] = argparse.Namespace(
            imagebuilder_host=getattr(args, arch+"_host"), version=args.version, target=target,
            apk=folder/name, apk_sha256=row["sha256"], binary=getattr(args, arch+"_binary"),
            sha256=getattr(args, arch+"_sha256"), public_key=args.public_key,
            public_key_sha256=args.public_key_sha256, index=folder/"packages.adb", index_sha256=digests[arch],
            index_public_key=args.index_public_key, index_public_key_sha256=args.index_public_key_sha256)
    # Keep the first architecture, the original receipt and both sets of trust
    # inputs pinned through the second read. Never publish partial confirmations.
    stable()
    for check in checks.values():
        apk.verify_repository_apk(check, exact_spec=INDEX_SPEC)
        stable()
    return receipt, ipk_pin, {label: check.index_sha256 for label, check in checks.items()}


class IndexParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, f"Invalid repository arguments; see {self.prog} --help.\n")


def verify_main(argv, *, indexes=False, apks_only=False, repositories=False):
    scope = "both APKs only" if apks_only else "both APKs and both feeds"
    if repositories:
        option = "--verify-apk-indexes" if apks_only else "--verify-indexes"
        parser = IndexParser(prog="build-native-apks.py " + option, allow_abbrev=False,
                             description=f"Verify {scope} and both 25.12 repositories offline.")
    elif indexes:
        option = "--build-apk-indexes" if apks_only else "--build-indexes"
        parser = IndexParser(prog="build-native-apks.py " + option, allow_abbrev=False,
                             description=f"Verify {scope}, then sign two local 25.12 indexes.")
        for name in ("index-signing-key", "index-public-key", "output"):
            parser.add_argument("--"+name, action=apk.STAGE.SingleInput, required=True,
                                type=lambda value: Path(nonempty(value)))
        parser.add_argument("--index-public-key-sha256", action=apk.STAGE.SingleInput, required=True, type=nonempty)
    else:
        option = "--verify-apks" if apks_only else "--verify"
        parser = argparse.ArgumentParser(prog="build-native-apks.py " + option, allow_abbrev=False,
                                         description=f"Verify {scope} without signing or installing.")
    values = ["receipt-sha256", "revision", "tree", "version", "amd64-sha256", "arm64-sha256", "public-key-sha256"]
    paths = ["pair", "amd64-host", "arm64-host", "amd64-binary", "arm64-binary", "public-key"]
    if repositories:
        values.extend(("amd64-index-sha256", "arm64-index-sha256", "index-public-key-sha256"))
        paths.extend(("repositories", "index-public-key"))
    if apks_only:
        parser.set_defaults(ipk_public_key=None, ipk_public_key_sha256=None, ipk_amd64_host=None, ipk_arm64_host=None)
    else:
        values.extend(("ipk-receipt-sha256", "ipk-public-key-sha256"))
        paths.extend(("ipk-amd64-host", "ipk-arm64-host", "ipk-public-key"))
    for name in values:
        parser.add_argument("--"+name, action=apk.STAGE.SingleInput, required=True, type=nonempty)
    parser.add_argument("--imagebuilder-release", choices=("25.12.6",), action=apk.STAGE.SingleInput,
                        help="use both official --ARCH-imagebuilder archives instead of the APK hosts "
                             "(Linux x86-64, Python 3.14+ compression.zstd, executable /tmp); "
                             "combined modes still require both 24.10 hosts")
    paths.extend(("amd64-imagebuilder", "arm64-imagebuilder"))
    for name in paths:
        optional = name in ("amd64-host", "arm64-host", "amd64-imagebuilder", "arm64-imagebuilder")
        parser.add_argument("--"+name, action=apk.STAGE.SingleInput, required=not optional,
                            type=lambda value: Path(nonempty(value)))
    args = parser.parse_args(argv)
    try:
        with ExitStack() as scope:
            if args.imagebuilder_release or args.amd64_imagebuilder or args.arm64_imagebuilder:
                # Check every selected receipt before projecting tools.
                # The full reader independently pins and rechecks both sets.
                if indexes:
                    for archive in (args.amd64_imagebuilder, args.arm64_imagebuilder):
                        native.require(archive and not args.index_signing_key.samefile(archive),
                                       "Use a separate signing path")
                records = [(args.pair/"openwrt-pair.json", 32768, args.receipt_sha256)]
                if not apks_only:
                    records.append((args.pair/"opkg-24.10/openwrt-ipk-pair.json", 8192, args.ipk_receipt_sha256))
                for record, limit, pin in records:
                    native.require(record.is_absolute() and record.resolve(strict=True) == record
                                   and record.lstat().st_nlink == 1 and apk.STAGE.SHA256.fullmatch(pin)
                                   and hashlib.sha256(apk.STAGE.read_input(record, limit)).hexdigest() == pin,
                                   "OpenWrt receipt differs")
                if not apks_only:
                    dual = load("openwrt_ipks", HERE / "build-native-ipks.py")
                    dual.independent_hosts(args.ipk_amd64_host, args.ipk_arm64_host)
            elif not args.amd64_host or not args.arm64_host:
                parser.error("provide two hosts or select both official archives")
            _official_hosts(vars(args), scope)
            if indexes:
                hashes = build_indexes(args, apks_only=apks_only)
            elif repositories:
                apk_pin, ipk_pin, hashes = verify_indexes(args, apks_only=apks_only)
            else:
                apk_pin, ipk_pin = verify(args, apks_only=apks_only)
        if indexes:
            for label, digest in hashes.items():
                print("openwrt_index_sha256", label, digest)
            return
        print("verified_openwrt_pair_sha256", apk_pin)
        if not apks_only:
            print("verified_openwrt_ipk_pair_sha256", ipk_pin)
        if repositories:
            for label, digest in hashes.items():
                print("verified_openwrt_index_sha256", label, digest)
    except (ValueError, OSError, EOFError, RecursionError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"OpenWrt verification refused ({type(exc).__name__}).\n")


# Published SHA-256s from https://downloads.openwrt.org/releases/25.12.6/targets/
# x86/64 and armsr/armv8. These are host tools, not firmware or Happy signing keys.
OFFICIAL = {
    "amd64": ("openwrt-imagebuilder-25.12.6-x86-64.Linux-x86_64.tar.zst",
              "a792e29bd2233cda67a0823030bfb53c0b61fbb3836b2063e88adf89730d563b"),
    "arm64": ("openwrt-imagebuilder-25.12.6-armsr-armv8.Linux-x86_64.tar.zst",
              "3d0128148395314c510fe7adfc5996cecec51f3011ea2acc560a9c21772301cf"),
}


# https://downloads.openwrt.org/releases/24.10.8/targets/{x86/64,armsr/armv8}/
IPK_OFFICIAL = {
    "amd64": ("openwrt-imagebuilder-24.10.8-x86-64.Linux-x86_64.tar.zst",
              "1b0511a92126ed97550d91295459f8869962f9b7c31dd3d0c7cda75c75825741"),
    "arm64": ("openwrt-imagebuilder-24.10.8-armsr-armv8.Linux-x86_64.tar.zst",
              "8b35f66bfa9acac7776c1ffb2b78884ca1d5a1d50b468e0935d5cfbe81f9a643"),
}


_FALLBACK_MAX = 512 << 20


def _fallback_blocks(zstd, data):
    # decompressobj exposes frame completion but has no max_length. RFC 8878
    # §3.1.1.2: a block has a 3-byte header and emits at most 128 KiB.
    # With 32 input bytes, even counting an in-flight block and a pending
    # flush, at most 12 such blocks can be emitted per call (including RLE).
    offset = total = 0
    native.require(type(data) is bytes and data, "Expected immutable compressed ImageBuilder")
    while offset < len(data):
        frame = zstd.ZstdDecompressor(max_window_size=128 << 20).decompressobj()
        while not frame.eof:
            if offset == len(data):
                raise EOFError("Incomplete ImageBuilder frame")
            chunk = data[offset:offset+32]
            block = frame.decompress(chunk)
            offset += len(chunk) - len(frame.unused_data)
            total += len(block)
            native.require(not frame.unconsumed_tail and len(frame.unused_data) < len(chunk)
                           and len(block) <= 12 * (128 << 10) and total <= _FALLBACK_MAX,
                           "Invalid or oversized ImageBuilder frame")
            if block:
                yield block


def _fallback_reader(data):
    import io
    from contextlib import contextmanager
    try:
        import zstandard as zstd
    except ImportError:
        zstd = None
    if (getattr(zstd, "__version__", None), getattr(zstd, "backend", None)) != ("0.25.0", "cext"):
        raise SystemExit("ImageBuilder requires compression.zstd or preinstalled zstandard 0.25.0 (cext)")

    class Replay(io.RawIOBase):
        def __init__(self):
            self.rewind()

        def rewind(self):
            self.blocks = _fallback_blocks(zstd, data)
            self.pending = memoryview(b"")
            self.position = 0

        def readable(self):
            return True

        def seekable(self):
            return True

        def tell(self):
            return self.position

        def readinto(self, buf):
            if not self.pending:
                self.pending = memoryview(next(self.blocks, b""))
            count = min(len(buf), len(self.pending))
            buf[:count] = self.pending[:count]
            self.pending = self.pending[count:]
            self.position += count
            return count

        def seek(self, offset, whence=io.SEEK_SET):
            # tarfile uses absolute positions. Never allocate a seek-sized buffer.
            if whence == io.SEEK_CUR:
                offset += self.position
            elif whence != io.SEEK_SET:
                raise io.UnsupportedOperation("Expected absolute ImageBuilder position")
            if not 0 <= offset <= _FALLBACK_MAX:
                raise ValueError("Invalid ImageBuilder position")
            if offset < self.position:
                self.rewind()
            scratch = memoryview(bytearray(65536))
            while self.position < offset:
                if not self.readinto(scratch[:offset-self.position]):
                    raise EOFError("ImageBuilder seek beyond end")
            return self.position

    @contextmanager
    def stream():
        try:
            with io.BufferedReader(Replay(), buffer_size=65536) as src:
                yield src
        except zstd.ZstdError:
            raise ValueError("Cannot decompress the selected ImageBuilder") from None
    return stream()


def _zstd_reader(data):
    import io
    try:
        from compression import zstd
    except ModuleNotFoundError as exc:
        if exc.name != "compression":
            raise
        return _fallback_reader(data)
    from contextlib import contextmanager
    @contextmanager
    def stream():
        try:
            with zstd.ZstdFile(io.BytesIO(data), "rb") as src:
                yield src
        except zstd.ZstdError:
            raise ValueError("Cannot decompress the selected ImageBuilder") from None
    return stream()


def _project_tools(stream, arch, host, *, ipk=None):
    # No extract()/extractall(): only the selected APK/fakeroot or usign launchers, their hidden
    # executable counterparts and direct host libraries. Other ImageBuilder
    # paths, in particular target tools and firmware, never become executable.
    import tarfile
    top = (IPK_OFFICIAL if ipk else OFFICIAL)[arch][0].removesuffix(".tar.zst")
    prefix = top+"/staging_dir/host/"
    tools = {"usign"} if ipk else {"apk","fakeroot","faked","fakeroot-tcp","faked-tcp"}
    names = tools | {"."+name+".bin" for name in tools}
    entries = {}
    def selected(name):
        if not name.startswith(prefix):
            return False
        parts = name[len(prefix):].split("/")
        return len(parts) == 2 and (parts[0] == "lib" or parts[0] == "bin" and parts[1] in names)
    with tarfile.open(fileobj=stream, mode="r:") as tar:
        for count, row in enumerate(tar, 1):
            name = row.name
            native.require(count <= 65536 and len(name) <= 1024 and name.split("/")[0] == top
                           and all(p not in ("", ".", "..") for p in name.split("/"))
                           and name.count("/") <= 48 and name not in entries and "\\" not in name
                           and row.type in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE,
                                            tarfile.LNKTYPE, tarfile.SYMTYPE)
                           and row.sparse is None and 0 <= row.size <= 96 << 20
                           and (row.isfile() or row.size == 0), "Invalid ImageBuilder member")
            entries[name] = row
        for name in entries:
            parent = name
            while "/" in parent:
                parent = parent.rsplit("/",1)[0]
                native.require(parent not in entries or entries[parent].isdir(), "Mixed ImageBuilder file types")
        def regular(name):
            seen = set()
            while True:
                native.require(selected(name) and name in entries and name not in seen and len(seen) <= 8,
                               "Unexpected ImageBuilder tool reference")
                seen.add(name)
                row = entries[name]
                if row.isfile():
                    return row
                link = row.linkname
                native.require((row.issym() or row.islnk()) and link and not link.startswith("/")
                               and "\\" not in link and len(link) <= 1024, "Invalid ImageBuilder tool link")
                if row.islnk():
                    name = link
                else:
                    parts = name[len(prefix):].split("/")[:-1]
                    for part in link.split("/"):
                        if part == "..":
                            native.require(parts, "ImageBuilder tool link leaves host")
                            parts.pop()
                        elif part != ".":
                            native.require(part, "Empty tool link component")
                            parts.append(part)
                    name = prefix+"/".join(parts)
        host.mkdir(mode=0o700)
        for kind in ("bin","lib"):
            (host/kind).mkdir(mode=0o700)
        total = 0
        for name, entry in entries.items():
            if not selected(name) or entry.isdir():
                continue
            member = regular(name)
            total += member.size
            native.require(0 < member.size and total <= 192 << 20, "Oversized tool projection")
            with tar.extractfile(member) as src:
                data = src.read(member.size+1)
            dest = host/name[len(prefix):]
            native.require(stat.S_ISDIR(host.lstat().st_mode) and stat.S_ISDIR(dest.parent.lstat().st_mode)
                           and dest.parent.resolve(strict=True) == dest.parent, "Changed private tool directory")
            native.require(len(data) == member.size, "Incomplete ImageBuilder tool")
            with dest.open("xb") as out:
                out.write(data)
            dest.chmod(0o700 if member.mode & 0o111 else 0o600)
            native.require(apk.STAGE.read_input(dest, member.size) == data, "ImageBuilder readback differs")
        if ipk:
            ipk.host_usign(host)
        else:
            apk.packaging_tools(host)
        for name in tools:
            exe = host/"bin"/name
            if exe.exists() and b"/."+name.encode()+b".bin" in apk.STAGE.read_input(exe, 96 << 20):
                native.require(os.access(host/"bin"/("."+name+".bin"), os.X_OK)
                               and (host/"lib/runas.so").is_file()
                               and any(os.access(p, os.X_OK) for p in (host/"lib").glob("ld-*.so*")),
                               "Incomplete ImageBuilder launcher")


def _official_hosts(args, scope, *, ipk=None):
    pins = IPK_OFFICIAL if ipk else OFFICIAL
    import tarfile
    release = args.pop("imagebuilder_release")
    paths = {arch:args.pop(arch+"_imagebuilder") for arch in pins}
    if release is None and not any(paths.values()):
        native.require(args["amd64_host"] and args["arm64_host"], "Two reviewed hosts required")
        return
    native.require(release == ("24.10.8" if ipk else "25.12.6") and all(paths.values()) and not args["amd64_host"]
                   and not args["arm64_host"] and sys.platform == "linux" and os.uname().machine == "x86_64",
                   "Select exactly two official archives on a Linux x86-64 build host")
    inputs = {}
    for arch, path in paths.items():
        filename, digest = pins[arch]
        native.require(path.is_absolute() and path.name == filename and path.resolve(strict=True) == path
                       and path.lstat().st_nlink == 1, "Use the canonical ImageBuilder archive")
        data = apk.STAGE.read_input(path, 48 << 20)
        native.require(hashlib.sha256(data).hexdigest() == digest, "ImageBuilder SHA-256 differs")
        inputs[arch] = data
    # Use independent private scratch, never a received directory or an
    # archive-selected extraction path. Keep the tools until build returns.
    native.require(Path("/tmp").resolve(strict=True) == Path("/tmp"), "Use canonical /tmp for the private tools")
    scratch = Path(scope.enter_context(tempfile.TemporaryDirectory(prefix="happy-ib-", dir="/tmp")))
    for arch in pins:
        host = scratch/arch
        with tempfile.TemporaryFile(dir=scratch) as raw, _zstd_reader(inputs.pop(arch)) as stream:
            while block := stream.read(1 << 20):
                native.require(raw.tell()+len(block) <= 512 << 20, "ImageBuilder tar exceeds limit")
                raw.write(block)
            raw.seek(0)
            try:
                _project_tools(raw, arch, host, ipk=ipk)
            except tarfile.TarError:
                raise ValueError("Invalid ImageBuilder archive") from None
        args[arch+"_host"] = host


def main():
    first = sys.argv[1:2]
    if first in (["--verify-indexes"], ["--verify-apk-indexes"]):
        return verify_main(sys.argv[2:], repositories=True, apks_only=first == ["--verify-apk-indexes"])
    if first in (["--build-indexes"], ["--build-apk-indexes"]):
        return verify_main(sys.argv[2:], indexes=True, apks_only=first == ["--build-apk-indexes"])
    if any(arg.split("=", 1)[0] == "--index-signing-key" for arg in sys.argv[1:]):
        raise SystemExit("Select --build-indexes or --build-apk-indexes first to specify index signing.")
    if first in (["--verify"], ["--verify-apks"]):
        return verify_main(sys.argv[2:], apks_only=first == ["--verify-apks"])
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)

    def option(name, *, path=False, **kwargs):
        parser.add_argument("--" + name, action=apk.STAGE.SingleInput,
                            type=(lambda value: Path(nonempty(value))) if path else nonempty, **kwargs)

    for name in ("native-version", "version", "revision", "public-key-sha256"):
        option(name, required=True)
    for arch in ("amd64", "arm64"):
        option(arch + "-sha256", required=True, help="independently approved Linux Happy ELF SHA-256")
    for name in ("signing-key", "public-key", "output"):
        option(name, required=True, path=True)
    for name in ("amd64-host", "arm64-host", "amd64-imagebuilder", "arm64-imagebuilder"):
        option(name, path=True)
    option("imagebuilder-release", choices=("25.12.6",),
           help="instead of two --ARCH-host paths, supply both official --ARCH-imagebuilder archives; "
                "Linux x86-64, Python 3.14+ with compression.zstd, executable /tmp and trusted base tools")
    for name in ("ipk-host", "ipk-signing-key", "ipk-public-key", "ipk-amd64-host", "ipk-arm64-host"):
        option(name, path=True)
    option("ipk-public-key-sha256")
    option("fresh-root", path=True, help="private dual-archive root instead of loose transferred programs")
    option("fresh-pins", metavar="AMD64_ARCHIVE_SHA,ARM64_ARCHIVE_SHA")
    option("relocated-product-pins", metavar="AMD64_RECORD_SHA,ARM64_RECORD_SHA",
           help="reuse both approved original product records under the same relative paths in this checkout")
    option("ipk-target", choices=("linux-amd64", "linux-arm64"),
           help="Select one optional 24.10 feed (default linux-amd64); requires all IPK options")
    args = parser.parse_args()
    if args.relocated_product_pins is None:
        del args.relocated_product_pins
    if args.imagebuilder_release is None and not args.amd64_imagebuilder and not args.arm64_imagebuilder:
        if not args.amd64_host or not args.arm64_host:
            parser.error("provide --amd64-host and --arm64-host or select both official archives")
    try:
        with ExitStack() as scope:
            staged.select_fresh(native, ROOT, vars(args), scope)
            _official_hosts(vars(args), scope)
            result = build(**vars(args))
        print("openwrt_pair_sha256", result.apk_pin)
        if args.ipk_amd64_host:
            print("openwrt_ipk_pair_sha256", result.ipk_pin)
    except (OSError, EOFError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"OpenWrt pair rejected ({type(error).__name__}); inspect output before retrying.\n")


if __name__ == "__main__":
    main()
