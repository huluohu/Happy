"""Same-run OpenWrt release handoff. Only the publish command can write a ref."""
import base64
import hashlib
import http.client
import importlib.util
import io
import json
import multiprocessing
import os
from pathlib import Path
import re
import runpy
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import zlib

HERE = Path(__file__).resolve().parent
contract = runpy.run_path(str(HERE / "feed-client-contract.py"))
ARCH, VERSION = contract["ARCH"], contract["VERSION"]
require, package_name = contract["require"], contract["package_name"]
public_der = contract["public_der"]
usign_key_id = contract["usign_key_id"]
PUBLIC_ASSETS = contract["PUBLIC_ASSETS"]

ROOT = HERE.parents[2]
BOARDS = {"amd64": "x86/64", "arm64": "armsr/armv8"}
BRANCH = "refs/heads/openwrt-feed"
MARKER = b"happy-openwrt-feed-v1\n"
BOT_NAME = "github-actions[bot]"
BOT_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com"
KEYS = ("APK", "INDEX", "IPK")
NATIVE_FILES = tuple(name for arch in ARCH for name in (arch, arch+"-product.json"))

# The first Linux release predates the signing pipeline. Appending its OpenWrt
# files is a manual dispatch that rebuilds the original commit in a separate
# worktree of this checkout, so it shares objects and the remote but never
# the dispatch commit's identity. Set only by the append commands.
APPEND_SOURCE = None
APPEND_BRANCH = "main"


def tree_root():
    """Where products are built and verified: this checkout, or the original one."""
    return APPEND_SOURCE or ROOT


def tool_dir():
    """The reviewed packaging tools next to this script, or the original release's own copy."""
    return (tree_root()/"packaging/native/openwrt-procd") if APPEND_SOURCE else HERE


def append_plan():
    """Pinned first-release contract: Linux download pins and additive planning."""
    return runpy.run_path(str(ROOT/"scripts/plan-openwrt-first-append.py"))


def source_git(*args):
    # The original worktree's own identity; git() stays bound to the dispatch checkout.
    return subprocess.check_output(["git", *args], cwd=tree_root(), timeout=120).decode().strip()


def git(*args, data=None, index=None, date=None):
    env = dict(os.environ)
    if index:
        env["GIT_INDEX_FILE"] = str(index)
    if date is not None:
        env["GIT_AUTHOR_NAME"] = env["GIT_COMMITTER_NAME"] = BOT_NAME
        env["GIT_AUTHOR_EMAIL"] = env["GIT_COMMITTER_EMAIL"] = BOT_EMAIL
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = date
    return subprocess.check_output(["git", *args], cwd=ROOT, env=env, input=data, timeout=120).decode().strip()


def checked_event(version, sha, publish):
    require(VERSION.fullmatch(version) and re.fullmatch("[a-f0-9]{40}", sha) and
            git("rev-parse", "HEAD") == sha, "Expected vX.Y.Z and the exact event commit")
    if publish:
        require(os.environ.get("NEW_RELEASE_TAG") == "true" and (os.environ["GITHUB_EVENT_NAME"] == "push" or (os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch" and os.environ.get("GITHUB_ACTOR") == "github-actions[bot]"))
                and os.environ["GITHUB_REF"] == "refs/tags/" + version, "Only new release tag pushes")


def checked_append_event(version):
    """An append is a manual run on the default branch. It never borrows the tag-event gate."""
    e = os.environ
    require(version == append_plan()["VERSION"], "Append supports only the pinned first release")
    require(e["GITHUB_EVENT_NAME"] == "workflow_dispatch" and e.get("GITHUB_REPOSITORY") == "huluohu/Happy"
            and e.get("GITHUB_REF") == "refs/heads/"+APPEND_BRANCH, "Append requires a manual run on the default branch")
    require(e.get("NEW_RELEASE_TAG") != "true", "Append never claims a release tag event")
    require(re.fullmatch("[a-f0-9]{40}", e["GITHUB_SHA"]) and git("rev-parse", "HEAD") == e["GITHUB_SHA"],
            "Expected the exact dispatch commit")


def common_dir(directory):
    path = subprocess.check_output(["git", "rev-parse", "--git-common-dir"], cwd=directory, timeout=120).decode().strip()
    return (Path(directory)/path).resolve(strict=True)


def append_identity():
    """The original worktree holds exactly the pinned first-release commit and nothing else."""
    plan = append_plan()
    commit, tree = plan["linux"]["SOURCE"], plan["linux"]["SOURCE_TREE"]
    worktree = tree_root()
    require(worktree.resolve(strict=True) == worktree and common_dir(worktree) == common_dir(ROOT)
            and source_git("rev-parse", "HEAD") == commit and source_git("rev-parse", "HEAD^{tree}") == tree
            and source_git("status", "--porcelain=v1", "--untracked-files=normal") == "",
            "First release worktree is not the clean pinned commit")
    return commit


def append_source(tmp):
    """Create the worktree of the original commit; it shares this checkout's objects and remote."""
    plan = append_plan()
    commit = plan["linux"]["SOURCE"]
    worktree = tmp/"openwrt-source"
    require(not worktree.exists(), "First release worktree already exists")
    present = subprocess.run(["git", "cat-file", "-e", commit+"^{commit}"], cwd=ROOT, stderr=subprocess.DEVNULL)
    if present.returncode != 0:
        git("fetch", "--no-tags", "origin", "refs/tags/"+plan["VERSION"])
    git("worktree", "add", "--detach", str(worktree), commit)
    return worktree


def output(name, value):
    with open(os.environ["GITHUB_OUTPUT"], "a") as f:
        print(name + "=" + value, file=f)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def regular(path, limit=80 << 20):
    info = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and 0 < info.st_size <= limit, "Unexpected input file")
    return path.read_bytes()


def write(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("xb") as f:
        f.write(data)


def run(script, *args, reviewed=False):
    """Run one packaging tool against the products. In append mode a tool is the first release's own
    copy, except a reviewed one: that is the copy next to this script, run with the first release's
    worktree as its source. The first release's IPK packager writes data archives without directory
    entries, which opkg cannot install completely, so the reviewed copy signs and verifies 24.10."""
    # Never forward raw tool output (including signer diagnostics) to the runner.
    separate = reviewed and APPEND_SOURCE
    tool = HERE/script if separate else tool_dir()/script
    env = dict(os.environ, HAPPY_OPENWRT_SOURCE_ROOT=str(tree_root())) if separate else None
    return subprocess.check_output([sys.executable, "-IB", tool, *args], cwd=tree_root(), env=env,
                                   stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL).decode().strip()


def locations(version):
    root = tree_root()
    for arch in ARCH:
        yield arch, root/"bin/packages"/f"happy-{version}-linux-{arch}"/"happy"
        yield arch+"-product.json", root/"bin/packages/native-evidence"/f"happy-{version}"/f"{arch}-product.json"


def pin_map(pins):
    require(isinstance(pins, dict) and set(pins) == set(NATIVE_FILES) and
            all(isinstance(pin, str) and re.fullmatch(r"[a-f0-9]{64}", pin) and pin != "0"*64
                for pin in pins.values()) and len(set(pins.values())) == len(NATIVE_FILES),
            "Expected distinct original ELF and v2 record digests")
    return pins


def intake_pins(artifact, token, publish):
    if not artifact and not token:
        require(not publish and os.environ["GITHUB_EVENT_NAME"] != "push",
                "Formal OpenWrt requires original same-run products")
        return None
    require(re.fullmatch(r"[1-9][0-9]{0,14}", artifact), "Expected one exact native artifact ID")
    values = token.split(":")
    require(len(values) == len(NATIVE_FILES), "Expected one four-part original product pin set")
    return pin_map(dict(zip(NATIVE_FILES, values, strict=True)))


def native_verifier():
    return runpy.run_path(str(tree_root()/"scripts/native-packages.py"))


def verify_products(version, expected=None):
    native = native_verifier()
    root = tree_root()
    source = native["source_identity"](root)
    files = dict(locations(version))
    stamp = native["OpenWrtProducts"].stamp
    before = {path: stamp(path) for path in files.values()}
    pins = {}
    web = set()
    for arch in ARCH:
        record = arch+"-product.json"
        row = native["_verified_program"](root, version, arch, "product", source,
                                          expected[record] if expected else None, offline_metadata=True)
        web.add(native["product_web_pin"](root, version, arch, row))
        pins[arch], pins[record] = row["sha256"], row["verificationSHA256"]
    require(len(web) == 1 and None not in web, "Native products have different or missing v2 frontend evidence")
    require((expected is None or pins == expected) and all(stamp(path) == key for path,key in before.items()),
            "Original native products differ from the approved transfer")
    return pin_map(pins)


def export_original(tmp, version):
    pins = verify_products(version)
    folder = tmp/"openwrt-native"
    folder.mkdir(mode=0o700)
    for name, path in locations(version):
        data = regular(path, (1 << 20) if name.endswith(".json") else (64 << 20))
        require(sha256(data) == pins[name], "Native product changed before export")
        write(folder/name, data)
    output("native_pins", ":".join(pins[name] for name in NATIVE_FILES))
    return pins


def native(tmp, version):
    for arch in ARCH:
        program = dict(locations(version))[arch]
        program.parent.mkdir(mode=0o700, parents=True)
        subprocess.run([sys.executable, "-IB", "scripts/native-packages.py", "product",
                        version, program, "linux", arch], cwd=tree_root(), check=True)
    pins = export_original(tmp, version)
    output("pins", json.dumps(pins, separators=(",", ":")))
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
        print("OpenWrt preview native inputs:", version, source_git("rev-parse", "HEAD"), file=f)
        for name, pin in pins.items():
            print(f"- {name}: `{pin}`", file=f)


def builders(work, signed, download=False):
    spec = importlib.util.spec_from_file_location("pair", tool_dir()/"build-native-apks.py")
    pair = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pair)
    options = {}
    for release, entries in (("25.12.6", pair.OFFICIAL), ("24.10.8", pair.IPK_OFFICIAL)):
        if not signed and release == "24.10.8":
            continue
        args = ["--imagebuilder-release", release]
        for arch, (name, digest) in entries.items():
            dest = work/name
            if download:
                url = f"https://downloads.openwrt.org/releases/{release}/targets/{BOARDS[arch]}/{name}"
                subprocess.run(["curl", "--disable", "--fail", "--silent", "--show-error", "--proto", "=https",
                                "--max-filesize", str(48 << 20), "--max-time", "240", "--retry", "2",
                                "--output", dest, url], check=True)
            require(sha256(regular(dest, 48 << 20)) == digest, "ImageBuilder digest mismatch")
            args += ["--"+arch+"-imagebuilder", dest]
        options[release] = args
    return options


def transfer(tmp, version, pins, prepare, source=None):
    files = dict(locations(version))
    stage = tmp/"openwrt-native"
    pin_map(pins)
    require(set(files) == {p.name for p in stage.iterdir()}, "Missing or unexpected native inputs")
    # A tag push builds the event commit; an append builds the pinned original commit.
    commit = source or os.environ["GITHUB_SHA"]
    for name, path in files.items():
        data = regular(stage/name if prepare else path, (1 << 20) if name.endswith(".json") else (64 << 20))
        require(sha256(data) == pins[name], "Native input differs from build job")
        if name.endswith(".json"):
            row = json.loads(data)
            require(row["format"] == "happy-native-build-verification-v2"
                    and row["sourceCommit"] == commit
                    and row["sourceTree"] == git("rev-parse", commit+"^{tree}"), "Wrong native product record")
        if prepare:
            write(path, data)
    return files


def layout(version):
    names = {"openwrt.json"}
    for label in ARCH.values():
        names.add(f"25.12/{label}/"+package_name(version, label, "apk"))
        names.add(f"25.12/{label}/packages.adb")
        names.add(f"24.10/{label}/"+package_name(version, label, "ipk"))
        names.update(f"24.10/{label}/"+item for item in ("Packages.gz", "Packages.sig"))
    return names


def receipt(text, title, path):
    digest = sha256(regular(path, 32768))
    require(text.split() == [title, digest], "Unconfirmed package receipt")
    return digest


def release_apk_public_keys(apk, index):
    normalized = []
    for raw in (apk, index):
        der = public_der(raw)
        payload = base64.b64decode(b"".join(raw.splitlines()[1:-1]), validate=True)
        # The public-key parser may ignore bytes after the parsed DER.
        # Artifacts preserve original public-file bytes, so refuse extras.
        require(bool(der) and payload == der, "OpenWrt release PEM must contain exact public DER")
        normalized.append(der)
    require(normalized[0] != normalized[1], "package and index public keys must be distinct")


def release_usign_public_key(key):
    # Publish the stock public-file form only. usign permits operator
    # comments that can contain unrelated information; never export them.
    key_id = usign_key_id(key)
    require(key.splitlines()[0] == ("untrusted comment: public key " + key_id).encode("ascii"),
            "OpenWrt IPK release key requires the stock public-key comment")


def signing_options(keys, raw):
    require(len(set(raw.values())) == 3 and len({os.environ[k+"_PIN"] for k in KEYS}) == 3,
            "APK, index and IPK require independent key pairs")
    inputs = {}
    for role in KEYS:
        material = base64.b64decode(os.environ[role+"_PUBLIC"], validate=True)
        secret = base64.b64decode(raw[role], validate=True)
        pin = os.environ[role+"_PIN"]
        require(sha256(material) == pin and secret != material and 0 < len(secret) <= 65536,
                "Wrong signing inputs")
        inputs[role] = material, secret, pin

    # A byte pin does not identify a signer: LF and CRLF can encode the
    # same public key. Enforce the client contract before writing any key.
    release_apk_public_keys(inputs["APK"][0], inputs["INDEX"][0])
    release_usign_public_key(inputs["IPK"][0])
    options = {}
    for role, (material, secret, pin) in inputs.items():
        public = keys/role/("operator.pub" if role == "IPK" else "operator.pem")
        private = keys/(role+".key")
        write(public, material)
        write(private, secret)
        options[role] = (private, ["--public-key", public, "--public-key-sha256", pin])
    return options


def approved_public_assets(keys):
    # Read only the public argument already used to build/verify each
    # repository. Never open, serialize, or expose the private tuple member.
    rows = {}
    for role, name in PUBLIC_ASSETS.items():
        args = keys[role][1]
        raw = contract["read_input"](args[1], 65536)
        require(sha256(raw) == args[3], "OpenWrt public key changed during signing")
        rows[name] = raw
    release_apk_public_keys(rows[PUBLIC_ASSETS["APK"]], rows[PUBLIC_ASSETS["INDEX"]])
    release_usign_public_key(rows[PUBLIC_ASSETS["IPK"]])
    return rows


def signed_packages(work, tools, common, build, tree, programs, keys):
    apk, ipk = work/"apks", work/"ipks"
    repositories = work/"indexes"
    apk_tool, ipk_tool = "build-native-apks.py", "build-native-ipks.py"
    apk_key, apk_pub = keys["APK"]
    ipk_key, ipk_pub = keys["IPK"]
    index_key, index_pub = keys["INDEX"]
    apk_args = [*common, *tools["25.12.6"], *apk_pub]
    ipk_args = [*common, *tools["24.10.8"], *ipk_pub]
    a = run(apk_tool, *apk_args, *build, "--signing-key", apk_key, "--output", apk)
    a_pin = receipt(a, "openwrt_pair_sha256", apk/"openwrt-pair.json")
    b = run(ipk_tool, *ipk_args, *build, "--signing-key", ipk_key, "--output", ipk, reviewed=True)
    b_pin = receipt(b, "openwrt_ipk_pair_sha256", ipk/"openwrt-ipk-pair.json")
    require(run(ipk_tool, "--verify", *ipk_args, "--tree", tree, "--pair", ipk,
                "--receipt-sha256", b_pin, reviewed=True).split() == ["verified_openwrt_ipk_pair_sha256", b_pin],
            "IPK pair not verified")
    verify = [*apk_args, "--tree", tree, "--pair", apk, "--receipt-sha256", a_pin,
              "--amd64-binary", programs["amd64"], "--arm64-binary", programs["arm64"],
              "--index-public-key", index_pub[1], "--index-public-key-sha256", index_pub[3]]
    result = run(apk_tool, "--build-apk-indexes", *verify, "--index-signing-key", index_key,
                 "--output", repositories)
    pins = {a: sha256(regular(repositories/label/"packages.adb", 8 << 20)) for a, label in ARCH.items()}
    expected = [f"{label} {pins[a]}" for a, label in ARCH.items()]
    require(sorted(result.splitlines()) == sorted("openwrt_index_sha256 "+x for x in expected),
            "Unexpected signed index receipts")
    checked = run(apk_tool, "--verify-apk-indexes", *verify, "--repositories", repositories,
                  "--amd64-index-sha256", pins["amd64"], "--arm64-index-sha256", pins["arm64"])
    require(sorted(checked.splitlines()) == sorted(["verified_openwrt_pair_sha256 "+a_pin] +
            ["verified_openwrt_index_sha256 "+x for x in expected]), "APK indexes not verified")
    return repositories, ipk


def package(tmp, version, sha, signed, raw):
    work = tmp/"openwrt-work"
    pins = json.loads(os.environ["PINS"])
    programs = transfer(tmp, version, pins, False, source=sha)
    tools = builders(work, signed)
    tree = git("rev-parse", sha+"^{tree}")
    products = {a: pins[a] for a in ARCH}
    pair = ["--revision", sha, "--amd64-sha256", products["amd64"], "--arm64-sha256", products["arm64"]]
    build = ["--native-version", version, "--relocated-product-pins",
             ",".join(pins[a+"-product.json"] for a in ARCH)]
    common = [*pair, "--version", version[1:]+"-r0"]
    public_assets = {}
    if signed:
        with tempfile.TemporaryDirectory(dir=work) as directory:
            keys = signing_options(Path(directory), raw)
            apk, ipk = signed_packages(work, tools, common, build, tree, programs, keys)
            public_assets = approved_public_assets(keys)
    else:
        fresh = work/"fresh"
        run("build-from-source.py", "--stage-native-pair", *pair, *build, "--output", fresh)
        for arch in ARCH:
            shutil.move(programs[arch], work/("preview-only-"+arch))
        archives = ",".join(sha256(regular(fresh/("linux-"+a)/"happy.tar.gz")) for a in ARCH)
        apk = ipk = work/"unsigned"
        result = run("stage-unsigned-apks.py", *common, *build, *tools["25.12.6"], "--tree", tree,
                     "--fresh-root", fresh, "--fresh-pins", archives, "--include-ipks", "24.10", "--output", apk)
        receipt(result, "unsigned_openwrt_apks_ipks_sha256", apk/"review/UNSIGNED.json")
    release, feed = tmp/"openwrt-release", tmp/"openwrt-feed"
    release.mkdir(mode=0o700)
    hashes = {}
    for label in ARCH.values():
        for family, kind, root, indexes in (("25.12", "apk", apk, ("packages.adb",)),
                                            ("24.10", "ipk", ipk, ("Packages.gz", "Packages.sig"))):
            name = package_name(version, label, kind)
            folder = root/(label if signed else kind+"-"+label)
            data = regular(folder/name)
            hashes[name] = sha256(data)
            write(release/name, data)
            if signed:
                write(feed/family/label/name, data)
                for item in indexes:
                    write(feed/family/label/item, regular(folder/item, 8 << 20))
    # GitHub Release carries the public bytes; the existing feed tree
    # records the same signer-approved pins without changing its layout.
    for name, data in public_assets.items():
        write(release/name, data)
        hashes[name] = sha256(data)
    manifest = json.dumps(dict(version=version, sourceCommit=sha, sourceTree=tree, products=products,
                               files=hashes, signed=signed), sort_keys=True).encode()+b"\n"
    write(release/"openwrt.json", manifest)
    if signed:
        write(feed/"openwrt.json", manifest)
        output("feed_sha256", bundle(feed, version, sha)[0])


def bundle(feed, version, sha):
    names = layout(version)
    folders = {str(parent) for name in names for parent in Path(name).parents if str(parent) != "."}
    require(feed.resolve(strict=True) == feed and {str(p.relative_to(feed)) for p in feed.rglob("*")} ==
            names | folders, "Unexpected feed layout")
    files = {name: regular(feed/name) for name in names}
    hashes = {name: sha256(data) for name, data in files.items()}
    manifest = json.loads(files["openwrt.json"])
    package_pins = {Path(k).name: h for k, h in hashes.items() if k.endswith((".apk", ".ipk"))}
    assets = manifest["files"]
    require(isinstance(assets, dict) and set(assets) == package_pins.keys() | set(PUBLIC_ASSETS.values())
            and all(isinstance(assets[n], str) and re.fullmatch(r"[a-f0-9]{64}", assets[n])
                    and assets[n] != "0"*64 for n in PUBLIC_ASSETS.values())
            and len({assets[n] for n in PUBLIC_ASSETS.values()}) == len(PUBLIC_ASSETS),
            "Invalid OpenWrt public key inventory")
    require(set(manifest) == {"version", "sourceCommit", "sourceTree", "products", "files", "signed"} and
            manifest["version"] == version and manifest["signed"] is True and manifest["sourceCommit"] == sha
            and manifest["sourceTree"] == git("rev-parse", sha+"^{tree}")
            and set(manifest["products"]) == set(ARCH)
            and all(re.fullmatch("[0-9a-f]{64}", pin) for pin in manifest["products"].values())
            and all(assets[n] == pin for n, pin in package_pins.items()),
            "Feed differs from signed release")
    return sha256(json.dumps(hashes, sort_keys=True).encode()), files


def semver(version):
    require(VERSION.fullmatch(version), "Expected stable version")
    return tuple(map(int, version[1:].split(".")))


def tree_files(revision):
    rows = {}
    for row in git("ls-tree", "-r", revision).splitlines():
        meta, path = row.split("\t")
        mode, kind, oid = meta.split()
        require(mode == "100644" and kind == "blob", "Unexpected feed branch member")
        rows[path] = oid
    return rows


def plan(previous, version, new):
    """Stable points to actual files, never symlinks. Preserve every prior version verbatim."""
    marker = git("hash-object", "--stdin", data=MARKER)
    require(set(new) == layout(version), "Incomplete new release")
    versions = {p.split("/")[0] for p in previous if p not in {"FORMAT"} and not p.startswith("stable/")}
    if previous:
        require(previous.get("FORMAT") == marker and versions, "Not a managed feed branch")
        latest = max(versions, key=semver)
        require(semver(version) >= semver(latest), "Older feed version")
        expected = {"FORMAT"} | {f"{v}/{name}" for v in versions for name in layout(v)}
        expected |= {"stable/"+name for name in layout(latest)}
        require(set(previous) == expected and all(previous["stable/"+name] == previous[latest+"/"+name]
                for name in layout(latest)), "Unexpected existing feed or inconsistent stable channel")
        if version == latest:
            # The push may have succeeded before the previous runner lost its
            # acknowledgement. Match every blob, including openwrt.json and
            # both sets of signed indexes, before accepting a read-only retry.
            require(all(previous[version+"/"+name] == git("hash-object", "--stdin", data=data)
                        for name, data in new.items()), "Existing version differs from signed feed")
            return previous
    else:
        git("hash-object", "-w", "--stdin", data=MARKER)
    rows = {p: oid for p, oid in previous.items() if not p.startswith("stable/")}
    rows["FORMAT"] = marker
    for name, content in new.items():
        oid = git("hash-object", "-w", "--stdin", data=content)
        rows[version+"/"+name] = rows["stable/"+name] = oid
    return rows


def commit_feed(parent, version, files, *, date=None):
    previous = tree_files(parent) if parent else {}
    require(not parent or previous, "Refusing unrelated empty branch")
    rows = plan(previous, version, files)
    if rows == previous:
        return parent
    with tempfile.TemporaryDirectory() as tmp:
        index = Path(tmp)/"index"
        git("read-tree", "--empty", index=index)
        git("update-index", "--index-info", index=index,
            data="".join(f"100644 {oid}\t{p}\n" for p, oid in sorted(rows.items())).encode())
        tree = git("write-tree", index=index)
    require(tree_files(tree) == rows, "Published tree differs from plan")
    parents = ["-p", parent] if parent else []
    return git("-c", "user.name="+BOT_NAME, "-c", "user.email="+BOT_EMAIL,
               "-c", "commit.gpgsign=false", "-c", "i18n.commitEncoding=UTF-8",
               "commit-tree", tree, *parents, "-m", "OpenWrt " + version, date=date)


def check_tag(version, sha):
    tag = "refs/tags/"+version
    tags = dict((ref, oid) for oid, ref in (line.split() for line in
                git("ls-remote", "origin", tag, tag+"^{}").splitlines()))
    require(tags.get(tag+"^{}", tags.get(tag)) == sha, "Release tag moved")


def publication_input(tmp, version, sha):
    digest, files = bundle(tmp/"openwrt-feed", version, sha)
    require(digest == os.environ["FEED_SHA256"], "Wrong run or feed digest")
    return digest, files


def remote_feed(refs=None):
    if refs is None:
        refs = git("ls-remote", "origin", BRANCH).split()
    parent = None
    if refs:
        require(len(refs) == 2 and refs[1] == BRANCH, "Unexpected feed ref")
        git("fetch", "--depth=1", "--no-tags", "origin", BRANCH)
        parent = git("rev-parse", "FETCH_HEAD")
        require(parent == refs[0], "Feed branch changed")
    return refs, parent


def plan_date(sha):
    epoch = git("show", "-s", "--format=%ct", sha)
    require(re.fullmatch(r"[0-9]{1,12}", epoch), "Invalid source commit timestamp")
    return "@" + epoch + " +0000"


def require_sealed_download_packages(downloads, seal, files):
    # Compare the actual upload inputs, not only the router artifact's
    # source receipt. The seal comes from the read-only collection step.
    checksums = regular(downloads/"SHA256SUMS.release", 64 << 10)
    require(seal == sha256(checksums) and checksums.endswith(b"\n"), "Wrong sealed Release downloads")
    rows = {}
    for row in checksums[:-1].split(b"\n"):
        match = re.fullmatch(rb"([a-f0-9]{64})  ([A-Za-z0-9][A-Za-z0-9._+-]{0,254})", row)
        require(match is not None, "Invalid Release checksum row")
        pin, name = (part.decode("ascii") for part in match.groups())
        require(name not in rows, "Duplicate Release checksum row")
        rows[name] = pin

    def unique(items):
        result = dict(items)
        require(len(result) == len(items), "Duplicate Release metadata key")
        return result

    raw = regular(downloads/"release.json", 4 << 20)
    require(sha256(raw) == rows.get("release.json"), "Wrong sealed Release record")
    doc = json.loads(raw, object_pairs_hook=unique)
    router = json.loads(files["openwrt.json"], object_pairs_hook=unique)
    require(isinstance(doc, dict) and isinstance(doc.get("files"), dict)
            and doc.get("mode") == "release" and doc.get("openwrtSigned") is True
            and all(doc.get(k) == router[k] for k in ("version", "sourceCommit", "sourceTree", "products")),
            "Sealed downloads and signed feed refer to different builds")
    for path, raw in files.items():
        name = Path(path).name
        if not name.endswith((".apk", ".ipk")):
            continue
        pin = sha256(raw)
        require(doc["files"].get(name) == rows.get(name) == pin
                and sha256(regular(downloads/name)) == pin,
                "OpenWrt package differs between sealed downloads and feed: "+name)

    key_names = set(PUBLIC_ASSETS.values())
    require({n for n in doc["files"] if n.startswith("happy-openwrt-")} == key_names
            and {n for n in rows if n.startswith("happy-openwrt-")} == key_names,
            "OpenWrt public key roster differs from the signer receipt")
    for name in sorted(key_names):
        require(router["files"].get(name) == doc["files"][name] == rows[name]
                == sha256(regular(downloads/name, 65536)),
                "OpenWrt public key differs from the signer receipt: "+name)


def prepare_publication(tmp, version, sha):
    _, files = publication_input(tmp, version, sha)
    require(regular(tmp/"router"/"openwrt.json", 32768) == files["openwrt.json"],
            "Software feed and release package receipts differ")
    require_sealed_download_packages(tmp/"downloads", os.environ["DOWNLOAD_SEAL"], files)
    refs, parent = remote_feed()
    check_tag(version, sha)
    commit = commit_feed(parent, version, files, date=plan_date(sha))
    require(git("ls-remote", "origin", BRANCH).split() == refs, "Feed changed while preparing draft")
    check_tag(version, sha)
    output("feed_parent", parent or "none")
    output("feed_commit", commit)


def append_published():
    """The published Linux downloads whose programs the rebuilt ones must equal."""
    plan = append_plan()
    names = sorted(name for name in plan["LINUX"] if name.endswith(".tar.gz"))
    require(len(names) == 4 and {name.rsplit("-linux-", 1)[1] for name in names} == {a+".tar.gz" for a in ARCH}
            and set(plan["LINUX"]) == set(names) | {"release.json", "SHA256SUMS.release"},
            "Unexpected published Linux download roster")
    return names


def archive_program(data, name, limit=64 << 20):
    """The one regular program member of a published archive. Nothing is extracted."""
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            members = [m for m in archive.getmembers() if m.name.rsplit("/", 1)[-1] == "happy"]
            require(len(members) == 1 and members[0].isfile() and not members[0].issym() and not members[0].islnk()
                    and 0 < members[0].size <= limit, "Published archive has no single regular program: "+name)
            with archive.extractfile(members[0]) as stream:
                program = stream.read(limit+1)
    except (tarfile.TarError, EOFError, OSError, zlib.error):
        raise ValueError("Published archive is unreadable: "+name) from None
    require(len(program) == members[0].size, "Published program is incomplete: "+name)
    return program


def append_original(tmp, version):
    """Sign nothing but the published programs: each rebuilt one equals both published archives."""
    plan, pins = append_plan(), verify_products(version)
    for arch in ARCH:
        checked = 0
        for name in sorted(append_published()):
            if not name.endswith("-linux-"+arch+".tar.gz"):
                continue
            size, digest = plan["LINUX"][name]
            data = regular(tmp/"published"/name, 64 << 20)
            require(len(data) == size and "sha256:"+sha256(data) == digest,
                    "Published download differs from its pin: "+name)
            require(sha256(archive_program(data, name)) == pins[arch],
                    "Rebuilt program differs from the published download: "+name)
            checked += 1
        require(checked == 2, "Expected the portable and systemd downloads for "+arch)
    output("native_pins", ":".join(pins[name] for name in NATIVE_FILES))


def release_row():
    """A read-only view of the published first release."""
    plan = append_plan()
    raw = subprocess.check_output(["gh", "api", "repos/huluohu/Happy/releases/"+str(plan["RELEASE_ID"])],
                                  cwd=ROOT, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=60)
    return json.loads(raw)


def append_pins(tmp, version, sha):
    """Size and digest of every signed OpenWrt download, bound to the verified feed bundle."""
    plan = append_plan()
    _, files = publication_input(tmp, version, sha)
    verified = {Path(k).name: v for k, v in files.items() if k.endswith((".apk", ".ipk"))}
    verified["openwrt.json"] = files["openwrt.json"]
    return plan["staged_downloads"](tmp/"openwrt-release", verified), files


def prepare_append_publication(tmp, version, sha):
    """Plan the feed only once the public Release already serves every signed OpenWrt file."""
    plan = append_plan()
    pins, files = append_pins(tmp, version, sha)
    require(plan["plan_append"](release_row(), pins) == [],
            "Release does not yet serve the signed OpenWrt files")
    refs, parent = remote_feed()
    check_tag(version, sha)
    commit = commit_feed(parent, version, files, date=plan_date(sha))
    require(git("ls-remote", "origin", BRANCH).split() == refs, "Feed changed while preparing draft")
    check_tag(version, sha)
    output("feed_parent", parent or "none")
    output("feed_commit", commit)


def public_copy(path, expected, deadline):
    # Direct HTTPS only. No checkout credentials, redirects, proxies, or body logs.
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return False
    connection = http.client.HTTPSConnection("raw.githubusercontent.com", timeout=min(20, remaining))
    try:
        connection.request("GET", path, headers={"Accept-Encoding": "identity"})
        with connection.getresponse() as response:
            if response.status != 200:
                if response.status in (404, 408, 429) or 500 <= response.status < 600:
                    return False
                raise ValueError("unexpected public feed response")
            if (response.getheader("Content-Encoding", "identity").lower() != "identity"
                    or response.length not in (None, len(expected))):
                return False
            offset = 0
            while time.monotonic() < deadline:
                block = response.read1(min(1 << 16, len(expected) - offset + 1))
                if not block:
                    return offset == len(expected)
                if expected[offset:offset + len(block)] != block:
                    return False
                offset += len(block)
            return False
    except (OSError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def public_feed_copies(version, commit, files, deadline, *, include_stable=True):
    # Release notes advertise both versioned forms. Only an active version
    # can also attest that the rolling stable channel serves these bytes.
    channels = (commit+"/"+version, "openwrt-feed/"+version)
    if include_stable:
        channels += ("openwrt-feed/stable",)
    pending = {"/huluohu/Happy/"+channel+"/"+name: files[name]
               for channel in channels for name in sorted(layout(version))}
    for delay in (0, 10, 30, 90, 180):
        if time.monotonic() + delay >= deadline:
            break
        if delay:
            time.sleep(delay)
        for path in list(pending):
            if time.monotonic() >= deadline:
                break
            if public_copy(path, pending[path], deadline):
                del pending[path]
        if not pending:
            return
    raise ValueError("public feed did not match signed bytes")


def public_feed_worker(version, commit, files, deadline, include_stable):
    try:
        public_feed_copies(version, commit, files, deadline, include_stable=include_stable)
    except (OSError, ValueError):
        # Do not send child diagnostics, URLs or response bytes to the runner.
        raise SystemExit(1) from None


def verify_public_feed(version, commit, files, *, timeout=360, include_stable=True):
    # Runs in the single-threaded Ubuntu hosted CLI. An isolated process gives
    # slow interaction (including DNS and drip-fed headers) a hard wall-clock
    # limit without replacing socket defaults or the runner's signal handlers.
    deadline = time.monotonic() + timeout
    worker = multiprocessing.get_context("fork").Process(
        target=public_feed_worker, args=(version, commit, files, deadline, include_stable), daemon=True)
    worker.start()
    try:
        worker.join(max(0, deadline - time.monotonic()))
        require(not worker.is_alive() and time.monotonic() < deadline, "Public feed readback deadline exceeded")
        require(worker.exitcode == 0, "public feed did not match signed bytes")
    finally:
        if worker.is_alive():
            worker.kill()
            worker.join(5)
        if not worker.is_alive():
            worker.close()


def require_version_tree(revision, version, files):
    rows = tree_files(revision)
    prefix = version+"/"
    pinned = {prefix+name: git("hash-object", "--stdin", data=data) for name, data in files.items()}
    require({key: oid for key, oid in rows.items() if key.startswith(prefix)} == pinned,
            "Remote version directory differs from signed feed")


def verify_historical_feed(refs, head, expected, prior, version, files):
    # Limit history transfer on a hosted shallow clone. An older or unrelated
    # commit without a provable ancestry is not a publication receipt.
    git("fetch", "--depth=65", "--filter=blob:none", "--no-tags", "origin", BRANCH)
    require(git("rev-parse", "FETCH_HEAD") == head, "Feed changed during ancestry check")
    try:
        base = git("merge-base", expected, head)
    except subprocess.CalledProcessError:
        raise ValueError("Cannot confirm earlier feed commit ancestry") from None
    require(base == expected, "Cannot confirm earlier feed commit ancestry")
    # An exact no-write plan can record the existing tip as both source
    # parent and publication commit. Otherwise check the actual parent edge.
    if prior != expected:
        header = git("cat-file", "commit", expected).partition("\n\n")[0]
        parents = [line[7:] for line in header.splitlines() if line.startswith("parent ")]
        require(parents == ([] if prior == "none" else [prior]), "Historical feed plan parent differs")
    require_version_tree(expected, version, files)
    require_version_tree(head, version, files)
    require(git("ls-remote", "origin", BRANCH).split() == refs, "Feed changed during historical readback")


def publish(tmp, version, sha):
    digest, files = publication_input(tmp, version, sha)
    require(os.environ.get("GITHUB_REPOSITORY") == "huluohu/Happy", "Unexpected public feed repository")
    expected = os.environ["PLANNED_FEED_COMMIT"]
    prior = os.environ["PLANNED_FEED_PARENT"]
    require(re.fullmatch(r"[a-f0-9]{40}", expected) and expected != "0"*40
            and (prior == "none" or re.fullmatch(r"[a-f0-9]{40}", prior) and prior != "0"*40),
            "Missing exact pre-draft feed plan")
    refs = git("ls-remote", "origin", BRANCH).split()
    observed = refs == [expected, BRANCH]
    try:
        _, parent = remote_feed(refs)
        historical = bool(parent and parent != expected and parent != prior)
        check_tag(version, sha)
        if historical:
            # The planned commit can already be on a newer feed branch. Only
            # reconcile its exact, immutable version; never write the old plan.
            verify_historical_feed(refs, parent, expected, prior, version, files)
            observed = True
            commit, head = expected, parent
        else:
            require(parent == expected or (parent or "none") == prior, "Feed parent differs from draft plan")
            commit = commit_feed(parent, version, files, date=plan_date(sha))
            require(commit == expected, "Signed version commit differs from draft plan")
            require(git("ls-remote", "origin", BRANCH).split() == refs, "Feed changed before push")
            if commit != parent:
                try:
                    git("push", "origin", commit+":"+BRANCH)
                except (OSError, ValueError, subprocess.SubprocessError):
                    # A lost push reply is not proof the server did not advance.
                    # Reconcile with the same single read; never retry the write here.
                    pass
                try:
                    require(git("ls-remote", "origin", BRANCH).split() == [commit, BRANCH],
                            "Unconfirmed feed push")
                except (OSError, ValueError, subprocess.SubprocessError) as exc:
                    raise ValueError("Feed push outcome unconfirmed. No rollback performed. "
                                     "Retry only with the same signed artifacts and plan.") from exc
                observed = True
            head = commit
            git("fetch", "--depth=1", "--no-tags", "origin", BRANCH)
            require(git("rev-parse", "FETCH_HEAD") == head, "Feed changed before remote readback")
            require_version_tree("FETCH_HEAD", version, files)
        check_tag(version, sha)
        if historical:
            verify_public_feed(version, commit, files, include_stable=False)
        else:
            verify_public_feed(version, commit, files)
        require(git("ls-remote", "origin", BRANCH).split() == [head, BRANCH], "Feed moved")
        check_tag(version, sha)
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            channels = (commit+"/"+version,)
            if not historical:
                channels = ("openwrt-feed/stable",) + channels
            for channel in channels:
                base = f"https://raw.githubusercontent.com/{os.environ['GITHUB_REPOSITORY']}/{channel}"
                for label in ARCH.values():
                    print(f"- {base}/25.12/{label}/packages.adb\n- {base}/24.10/{label}", file=f)
        output("base_url", f"https://raw.githubusercontent.com/{os.environ['GITHUB_REPOSITORY']}/openwrt-feed/{version}")
        output("feed_sha256", digest)
        output("feed_commit", commit)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        if not observed:
            raise
        raise ValueError("Feed commit already observed on remote; public delivery unconfirmed. "
                         "No rollback performed. Retry only with the same signed artifacts and plan.") from exc


def main(command):
    os.umask(0o077)
    raw = {k: os.environ.pop(k+"_PRIVATE") for k in KEYS} if command == "sign" else None
    version, sha = os.environ["VERSION"], os.environ["GITHUB_SHA"]
    tmp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    publish_flag = os.environ.get("PUBLISH", "false")
    require(publish_flag in ("true", "false"), "Invalid mode")
    signed = publish_flag == "true"
    if os.environ.get("APPEND_VERSION"):
        return append_main(command, version, tmp, signed, raw)
    require(command in ("check", "native", "export-original", "prepare", "sign", "preview", "plan", "publish"),
            "Unexpected command or mode")
    checked_event(version, sha, signed)
    if command == "check":
        pins = intake_pins(os.environ.get("NATIVE_ID", ""), os.environ.get("NATIVE_PINS", ""), signed)
        if pins is not None:
            output("pins", json.dumps(pins, separators=(",", ":")))
        return
    if command == "native":
        require(not signed and os.environ["GITHUB_EVENT_NAME"] != "push", "Independent build is preview-only")
        native(tmp, version)
    elif command == "export-original":
        export_original(tmp, version)
    elif command == "prepare":
        pins = json.loads(os.environ["PINS"])
        transfer(tmp, version, pins, True)
        verify_products(version, pins)
        (tmp/"openwrt-work").mkdir(mode=0o700)
        builders(tmp/"openwrt-work", signed, download=True)
        if signed:
            check_tag(version, sha)
    elif command == "plan" and signed:
        prepare_publication(tmp, version, sha)
    elif command == "publish" and signed:
        publish(tmp, version, sha)
    elif command == ("sign" if signed else "preview"):
        package(tmp, version, sha, signed, raw)
    else:
        raise ValueError("Unexpected command or mode")


def append_main(command, version, tmp, signed, raw):
    """Explicit first-release append mode. Every command revalidates the dispatch and the worktree."""
    global APPEND_SOURCE
    require(command in ("append-source", "append-published", "native", "append-original", "prepare",
                        "sign", "preview", "plan", "publish"), "Unexpected append command")
    require(os.environ["APPEND_VERSION"] == version, "Append version differs from the release version")
    checked_append_event(version)
    APPEND_SOURCE = append_source(tmp) if command == "append-source" else tmp/"openwrt-source"
    sha = append_identity()
    if command == "append-source":
        return
    if command == "append-published":
        print("\n".join(append_published()))
        return
    if command == "native":
        # The native step never holds keys, whichever mode the dispatch selected.
        native(tmp, version)
    elif command == "append-original":
        append_original(tmp, version)
    elif command == "prepare":
        pins = json.loads(os.environ["PINS"])
        transfer(tmp, version, pins, True, source=sha)
        verify_products(version, pins)
        (tmp/"openwrt-work").mkdir(mode=0o700)
        builders(tmp/"openwrt-work", signed, download=True)
        if signed:
            check_tag(version, sha)
    elif command == "plan":
        require(signed, "Append planning needs the signed feed")
        prepare_append_publication(tmp, version, sha)
    elif command == "publish":
        require(signed, "Append publication needs the signed feed")
        publish(tmp, version, sha)
    elif command in ("sign", "preview"):
        require(signed == (command == "sign"), "Append signing mode differs from the command")
        package(tmp, version, sha, signed, raw)


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f"OpenWrt {sys.argv[1]} failed in {Path(exc.cmd[0]).name}, exit {exc.returncode}") from None
    except (ValueError, OSError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
        raise SystemExit(f"OpenWrt {sys.argv[1]} refused: {exc if type(exc) is ValueError else type(exc).__name__}") from None
