#!/usr/bin/env python3
"""Collect only this run's verified non-container downloads, then seal and publish once."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
from types import SimpleNamespace
import shutil
import stat
import subprocess
import tarfile
import tempfile
import zlib

SHA = re.compile("[0-9a-f]{64}")
ARCHES = ("amd64", "arm64")
OPENWRT = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                            "packaging/native/openwrt-procd/feed-client-contract.py"))
OPENWRT_PUBLIC = frozenset(OPENWRT["PUBLIC_ASSETS"].values())


def require(ok, message):
    if not ok:
        raise ValueError(message)


def numeric(tag):
    require(bool(re.fullmatch(r"v(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}", tag))
            and tag != "v0.0.0" and len(tag) <= 11, "Expected a supported nonzero vMAJOR.MINOR.PATCH tag")
    return tag[1:]


def source(tag):
    numeric(tag)
    commit, tree = subprocess.check_output(["git", "rev-parse", "HEAD", "HEAD^{tree}"], text=True).split()
    require(commit == os.environ["GITHUB_SHA"], "Checkout differs from the triggering commit")
    return dict(version=tag, sourceCommit=commit, sourceTree=tree)


def unique(items):
    result = dict(items)
    require(len(result) == len(items), "Duplicate receipt key")
    return result


def regular(path, limit=1 << 30):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and 0 < s.st_size <= limit, "Unsafe asset: "+path.name)


def record(path):
    regular(path, 4 << 20)
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def sha(path):
    regular(path)
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def write(path, value):
    with path.open("x", encoding="ascii") as f:
        json.dump(value, f, indent=2, sort_keys=True)
        f.write("\n")


def checksums(directory, names):
    return "".join(sha(directory/name)+"  "+name+"\n" for name in sorted(names))


def core_release(tag):
    # A missing NAS approval must never silently narrow a different release.
    return tag in {"v0.1.0", "v0.1.1", "v0.1.2", "v0.1.3", "v0.1.4"}


def partial_nas(tag):
    # A version-bound exception: DSM and fnOS packages ship without the QNAP
    # QPKG while its vendor lifecycle scripts are still being implemented.
    # Never silently narrow a different release.
    return tag in {"v0.1.5", "v0.1.6", "v0.1.7"}


def fnos_signed(tag):
    # A version-bound decision like partial_nas: the listed releases carry the
    # fnOS developer signature and name the package without "-unsigned"; every
    # other release keeps its reviewed unsigned artifact. Add each release that
    # ships a signed package here in its Release commit.
    return tag in {"v0.1.7"}


def scoped_linux_names(tag):
    return {n for n in linux_names(tag) if not core_release(tag) or "-darwin-" not in n}


def linux_names(tag):
    return {f"happy-{tag}-{system}-{arch}.tar.gz" for system in ("linux", "darwin") for arch in ARCHES} | {
        f"happy-native-{tag}-linux-{arch}.tar.gz" for arch in ARCHES}


def check_desktop_checksums(tag, files, *, scoped=False):
    # The stock package job writes an ASCII sorted desktop-only checksum
    # manifest. Verify its hash against that exact projection of the already
    # checked transported archives, rather than trusting a hash of any text.
    names = scoped_linux_names(tag) if scoped else linux_names(tag)
    expected = "".join(files[name]+"  "+name+"\n" for name in sorted(names))
    require(files["SHA256SUMS"] == hashlib.sha256(expected.encode("ascii")).hexdigest(),
            "Desktop archive checksums differ")


def router_names(tag, *, signed=False):
    v = numeric(tag)
    packages = {name for arch in ("x86_64", "aarch64_generic")
                for name in (f"happy-{v}-r0-{arch}.apk", f"happy_{v}-r0_{arch}.ipk")}
    return packages | OPENWRT_PUBLIC if signed else packages


def inventory(identity, packages):
    # Invoked only after stock verify-packages.py has checked both archives per architecture.
    tag = identity["version"]
    linux = linux_names(tag)
    products, web = {}, set()
    for arch in ARCHES:
        row = record(packages/f"native-evidence/happy-{tag}/{arch}-product.json")
        require(row["format"] == "happy-native-build-verification-v2" and row["kind"] == "product"
                and all(row[k] == identity[k] for k in ("sourceCommit","sourceTree"))
                and row["sha256"] == sha(packages/f"happy-{tag}-linux-{arch}/happy")
                and SHA.fullmatch(row["webDistSHA256"]), "Native product provenance differs")
        products[arch] = row["sha256"]
        web.add(row["webDistSHA256"])
    require(len(web) == 1, "Mixed frontend generations")
    write(packages/"desktop.json", dict(**identity, products=products, webDistSHA256=web.pop(),
                                        files={name:sha(packages/name) for name in linux|{"SHA256SUMS"}}))


def roster(folder, expected):
    require(folder.is_dir() and not folder.is_symlink() and {p.name for p in folder.iterdir()} == expected,
            "Missing or unexpected files in "+folder.name)
    return {name:sha(folder/name) for name in expected}


def match_receipt(root, name, expected):
    files = roster(root, set(expected["files"])|{name})
    del files[name]
    require(files == expected["files"], "Artifact bytes changed: "+name)


def nas_plan(identity, raw):
    # This is the public repository variable only. The producer still checks
    # artifact bytes against independent approvals and its pinned tool hashes.
    builder = runpy.run_path(str(Path(__file__).with_name("build-release-nas.py")))
    config = builder["approvals"](raw, identity["version"], identity, signed=fnos_signed(identity["version"]))
    if not partial_nas(identity["version"]):
        required = {"dsm", "vendor", "qnap", "fnos"}
        missing = sorted(required - config.keys())
        require(not missing, "HAPPY_NAS_APPROVALS missing: " + ", ".join(missing) + "; see docs/nas-release.md")
    # A partial scope may start from the bare skeleton: the NAS job prints the
    # actual per-target digests on the first mismatch, and the publication
    # gate still refuses to ship until every declared platform is approved.
    require(isinstance(config.get("dsmBuild"), int) and 1 <= config["dsmBuild"] < 2**31,
            "Missing NAS producer build number")
    pins = [builder["FNPACK"]]
    if "qnap" in config:
        pins.append(builder["QDK"]["QDK_ASSET_SHA256"])
    for pin in pins:
        require(isinstance(pin, str) and SHA.fullmatch(pin), "Missing NAS producer tool SHA-256 pin")
    # Check the same independently pinned QDK guard inputs that collection
    # will require, before the runner builds a cohort that cannot be collected.
    if "qnap" in config:
        qnap = Path(__file__).resolve().parents[1]/"packaging/native/qnap/build-pair.py"
        release_guard_pin(runpy.run_path(str(qnap)))


def stcp_plan(identity, selection):
    if not selection:
        return "off"
    tag, _, commit = selection.partition("@")
    numeric(tag)
    require(re.fullmatch("[0-9a-f]{40}",commit), "Expected HAPPY_STCP_RELEASE=vX.Y.Z@full-commit")
    if tag != identity["version"]:
        return "off"
    require(commit == identity["sourceCommit"], "Wrong STCP opt-in commit")
    return "on"


def stcp_names(tag):
    return {a:f"happy-frp-{tag}-linux-{a}.tar" for a in ARCHES}


def check_stcp(identity, desktop, base, folder, pins):
    # Job outputs are independent of the downloaded artifact. Do not execute
    # any input, extract archives, or infer opt-in from the presence of files.
    require(re.fullmatch("[0-9a-f]{64}(:[0-9a-f]{64}){3}",pins), "Incomplete STCP pins")
    pair, original, *digests = pins.split(":")
    names = stcp_names(identity["version"])
    files = dict(zip(names.values(),digests))
    require(sha(desktop/"desktop.json") == original and roster(folder,set(files)) == files,
            "Different STCP producer outputs")
    reader = runpy.run_path(str(Path(__file__).with_name("linux-stcp-companion.py")))
    for arch,name in names.items():
        args = SimpleNamespace(arch=arch, pair_sha256=pair, version=identity["version"],
                               source_commit=identity["sourceCommit"], source_tree=identity["sourceTree"])
        with reader["source"](folder/name,98 << 20) as (src,_):
            reader["inspect"](args,src,desktop=base)
    return files,dict(signed=False,pairingSHA256=pair)



def https_plan(identity, raw):
    if not raw:
        return "off"
    tag, _, commit = raw.partition("@")
    numeric(tag)
    require(re.fullmatch("[0-9a-f]{40}", commit), "Expected HAPPY_LINUX_HTTPS_RELEASE=vX.Y.Z@full-commit")
    if tag != identity["version"]:
        return "off"
    require(commit == identity["sourceCommit"], "Different Linux HTTPS commit")
    return "on"


def https_tools():
    return runpy.run_path(str(Path(__file__).with_name("review-linux-https-pair.py")))


def https_observe(identity, desktop, folder, ids):
    selection = identity["version"] + "@" + identity["sourceCommit"]
    require(os.environ["GITHUB_REPOSITORY"] == "huluohu/Happy", "Unexpected repository")
    return https_tools()["observation"](selection, os.environ["GITHUB_RUN_ID"], *ids, desktop, folder)


def https_assets(identity, folder, products, web, context):
    # Works on both a separate proposal and the final flattened release.
    tools = https_tools()
    pair = tools["pair"]
    desktop_id, pair_id, approved = context.split(":")
    path = folder / pair["RECEIPT"]
    pin = sha(path)
    doc = record(path)
    files = pair["receipt_files"](identity, doc, pin)
    statement = tools["statement"](os.environ["GITHUB_RUN_ID"], desktop_id, pair_id, pin, doc)
    require(os.environ["GITHUB_REPOSITORY"] == "huluohu/Happy"
            and hashlib.sha256(statement).hexdigest() == approved
            and doc["webDistSHA256"] == web
            and {k:v["happySHA256"] for k,v in doc["archives"].items()} == products
            and all(sha(folder / name) == digest for name, digest in files.items()),
            "HTTPS pair differs from the review")
    return files, dict(profile=pair["PROFILE"], statementSHA256=approved,
                       signed=False, freshOnly=True, sameReleaseRestartOnly=True,
                       upgradeAuthorized=False, rollbackAuthorized=False)


def https_collect(identity, desktop, folder, ids, approved, publish):
    observed = hashlib.sha256(https_observe(identity, desktop, folder, ids)).hexdigest()
    if not publish:
        require(not approved, "Preview may not use a release review")
        return None  # Keep proposal artifacts separate on manual dry runs.
    require(approved == observed, "Missing or mismatched independent HTTPS review")
    return ":".join((*ids, approved))


def https_links(tag, files):
    pair = https_tools()["pair"]
    def link(name):
        require(name in files, "Missing HTTPS download")
        return f"[{name}]({download_url(tag, name)})"
    return ("\n\n### Linux systemd HTTPS (optional ABI 2)\n\n"
            "Unsigned, fresh installation and same-release restart only. "
            "Not an ABI 1 upgrade, migration or rollback. Enroll the owner and provision "
            "loopback TLS before starting. Verify all three files against SHA256SUMS.release.\n\n"
            + "\n".join("- " + link(name) for name in [*pair["names"](tag).values(), pair["RECEIPT"]])
            + f"\n\n[Setup and limitations](https://github.com/huluohu/Happy/blob/{tag}/docs/linux-https-pair.md)\n")


def linux_helper_review(identity, files, review, directory=None, *, products=None):
    """Verify same-run evidence; this is never a receiver's independent approval."""
    require(isinstance(review, dict) and set(review) ==
            {"format", "approved", "sourceCommit", "sourceTree", "artifacts"}
            and review["format"] == "happy-native-review-v1" and review["approved"] is False
            and all(review[k] == identity[k] for k in ("sourceCommit", "sourceTree"))
            and isinstance(review["artifacts"], list) and len(review["artifacts"]) == len(ARCHES),
            "Missing or mismatched Linux helper review")
    require(directory is None or products is not None, "Linux installer needs same-run product pins")
    helper_pins = set()
    reader = (runpy.run_path(str(Path(__file__).with_name("receive-native-helper.py")))["read_helper"]
              if directory is not None else None)
    for arch, row in zip(ARCHES, review["artifacts"]):
        name = f"happy-native-{identity['version']}-linux-{arch}.tar.gz"
        require(isinstance(row, dict) and set(row) == {"arch", "bundle", "bundleSHA256", "helperSHA256"}
                and (row["arch"], row["bundle"], row["bundleSHA256"]) == (arch, name, files.get(name))
                and isinstance(row["bundleSHA256"], str) and SHA.fullmatch(row["bundleSHA256"])
                and isinstance(row["helperSHA256"], str) and SHA.fullmatch(row["helperSHA256"])
                and row["helperSHA256"] not in ("0"*64, row["bundleSHA256"], *helper_pins),
                "Wrong Linux helper architecture, archive or digest")
        helper_pins.add(row["helperSHA256"])
        if reader is not None:
            with (directory/name).open("rb") as stream:
                reader(stream, arch, row["bundleSHA256"], row["helperSHA256"],
                       source=(identity["sourceCommit"], identity["sourceTree"]), product_pin=products[arch])
    return review


def nas_status_accepted(status, tag, identity, products, extras, publish):
    # A formal publication accepts the NAS record only when nothing is blocked,
    # with one declared exception: the partial scope ships DSM and fnOS while
    # the QNAP package stays blocked, so its record keeps that single entry.
    blocked = status["blocked"] if isinstance(status["blocked"], dict) else {"malformed": True}
    exempt = {"qnap"} if partial_nas(tag) else set()
    return (status["format"] == "happy-nas-release-v1" and status["version"] == tag
            and status["source"] == identity["sourceCommit"] and status["tree"] == identity["sourceTree"]
            and status["binaries"] == products and status["signed"] is False and status["qnapFreshOnly"] is True
            and status["artifacts"] == extras
            and (not publish or (set(blocked) <= exempt and status["state"] == ("blocked" if blocked else "ready"))))


def gather(identity, desktop, router, nas, output, publish, *, linux_handoff=None, stcp=None, https=None, restart=None):
    tag = identity["version"]
    base = record(desktop/"desktop.json")
    products = base["products"]
    require(set(products) == set(ARCHES) and len(set(products.values())) == 2
            and all(SHA.fullmatch(p) for p in products.values()) and SHA.fullmatch(base["webDistSHA256"])
            and set(base["files"]) == linux_names(tag)|{"SHA256SUMS"}
            and base == dict(**identity, products=products, webDistSHA256=base["webDistSHA256"], files=base["files"]),
            "Desktop source or roster differs")
    match_receipt(desktop, "desktop.json", base)
    check_desktop_checksums(tag, base["files"])
    helpers = linux_helper_review(identity, base["files"], linux_handoff, directory=desktop, products=products)
    packages = record(router/"openwrt.json")
    require(set(packages["files"]) == router_names(tag, signed=publish) and packages["signed"] is publish
            and packages == dict(**identity, products=products, files=packages["files"], signed=publish),
            "OpenWrt source, products, signing mode or roster differs")
    match_receipt(router, "openwrt.json", packages)
    build = readback = None
    if core_release(tag):
        require(not nas.exists() and not nas.is_symlink(), "Unexpected NAS input for this version")
        require(stcp is None and https is None, "Unexpected optional assets for this version")
        linux = {n: base["files"][n] for n in scoped_linux_names(tag)}
        if restart is None:
            sources = [(desktop, linux), (router, packages["files"])]
        else:
            reviewer = runpy.run_path(str(Path(__file__).with_name("review-linux-https-pair.py")))
            replaced, helpers = reviewer["check_plain_restart_pair"](identity, desktop, restart, helpers)
            require(set(replaced) == {n for n in linux if n.startswith("happy-native-")},
                    "Different Linux installer selection")
            sources = [(desktop, {n: pin for n, pin in linux.items() if n not in replaced}),
                       (restart, replaced), (router, packages["files"])]
    else:
        require(restart is None, "Unexpected Linux fresh-only pair for this release scope")
        status = record(nas/"nas-status.json")
        build = status["dsmBuild"]
        if publish and "dsmReadback" in status:
            readback = dsm_readback_profile()
            require(status["dsmReadback"] == readback["profile"], "Unknown DSM staged readback profile")
        extras = check_nas(identity, nas, products, base, publish, status, desktop=desktop, dsm_readback=readback)
        require(nas_status_accepted(status, tag, identity, products, extras, publish), "NAS status or approvals differ")
        sources = [(desktop,base["files"]), (router,packages["files"]), (nas,extras)]
    optional = {}
    if readback is not None:
        optional["dsmReadback"] = readback
    if stcp is not None:
        files,optional["stcp"] = check_stcp(identity,desktop,base,*stcp)
        sources.append((stcp[0],files))
    if https is not None:
        require(publish, "HTTPS downloads require a reviewed tag")
        folder = desktop.parent / "https"
        files, optional["httpsRestart"] = https_assets(identity, folder, products, base["webDistSHA256"], https)
        require(roster(folder, set(files)) == files, "Different HTTPS proposal")
        sources.append((folder, files))
    output.mkdir(mode=0o700)
    expected = {}
    for folder, files in sources:
        for name, digest in files.items():
            require(name not in expected, "Duplicate release asset")
            shutil.copyfile(folder/name, output/name)
            require(sha(output/name) == digest, "Asset changed during assembly")
            expected[name] = digest
    if core_release(tag):
        (output/"SHA256SUMS").write_text(checksums(output, scoped_linux_names(tag)), encoding="ascii")
        expected["SHA256SUMS"] = sha(output/"SHA256SUMS")
        optional["releaseScope"] = "linux-openwrt-docker"
        if restart is not None:
            optional["linuxSystemd"] = "fresh-install-and-same-release-restart"
    # NAS flags state the support policy, not availability. Only the files field lists
    # the actual downloads; an unapproved dry run can have no NAS packages.
    if partial_nas(tag):
        optional["nasPartial"] = True
    if fnos_signed(tag):
        optional["fnosSigned"] = True
    write(output/"release.json", dict(**identity, products=products, webDistSHA256=base["webDistSHA256"],
                                     files=expected, linuxInstallerHelpers=helpers, mode="release" if publish else "dry-run",
                                     openwrtSigned=publish, nasSigned=False, qnapFreshOnly=True, dsmBuild=build, **optional))
    (output/"SHA256SUMS.release").write_text(checksums(output, set(expected)|{"release.json"}), encoding="ascii")
    return sha(output/"SHA256SUMS.release")


def sealed(identity, folder, pin, *, stcp=False, https=None, with_build=False, with_products=False):
    # The seal is the output of the read-only job, never a value supplied by the downloaded set.
    require(sha(folder/"SHA256SUMS.release") == pin, "Release seal changed")
    manifest = record(folder/"release.json")
    require(manifest["mode"] == "release" and manifest["openwrtSigned"] is True
            and manifest.get("nasSigned") is False and manifest.get("qnapFreshOnly") is True
            and all(manifest[k] == identity[k] for k in identity), "Wrong source, release mode or NAS policy")
    core = core_release(identity["version"])
    require(("releaseScope" in manifest) == core, "Different approved release scope")
    expected = scoped_linux_names(identity["version"]) | router_names(identity["version"], signed=True) | {"SHA256SUMS"}
    if core:
        require(manifest["releaseScope"] == "linux-openwrt-docker" and manifest["dsmBuild"] is None
                and not stcp and https is None and "dsmReadback" not in manifest, "Different approved release scope")
    else:
        expected |= nas_names(identity["version"], manifest["dsmBuild"],
                              qnap=not partial_nas(identity["version"]))
        require(manifest.get("nasPartial", False) == partial_nas(identity["version"]),
                "Different NAS release scope")
        require(manifest.get("fnosSigned", False) == fnos_signed(identity["version"]),
                "Different fnOS signature policy")
    if "linuxSystemd" in manifest:
        require(core and manifest["linuxSystemd"] == "fresh-install-and-same-release-restart",
                "Unexpected Linux installer lifecycle")
    if "dsmReadback" in manifest:
        require(manifest["dsmReadback"] == dsm_readback_profile(), "Wrong sealed DSM readback profile")
    require(("stcp" in manifest) == stcp, "Changed STCP selection")
    if stcp:
        note = manifest["stcp"]
        require(set(note) == {"signed","pairingSHA256"} and note["signed"] is False
                and SHA.fullmatch(note["pairingSHA256"]), "Wrong STCP receipt")
        expected.update(stcp_names(identity["version"]).values())
    require(("httpsRestart" in manifest) == (https is not None), "Changed Linux HTTPS selection")
    if https is not None:
        assets, note = https_assets(identity, folder, manifest["products"], manifest["webDistSHA256"], https)
        require(json.dumps(manifest["httpsRestart"], sort_keys=True) == json.dumps(note, sort_keys=True),
                "Changed Linux HTTPS support policy")
        expected.update(assets)
    require(set(manifest["files"]) == expected, "Incomplete release")
    files = roster(folder, expected | {"release.json","SHA256SUMS.release"})
    require(all(files[n] == manifest["files"][n] for n in expected)
            and checksums(folder, expected|{"release.json"}).encode() == (folder/"SHA256SUMS.release").read_bytes(),
            "Sealed release contents differ")
    check_desktop_checksums(identity["version"], files, scoped=True)
    linux_helper_review(identity, files, manifest.get("linuxInstallerHelpers"))
    if with_products:
        require(with_build, "Expected both build and native products")
        return files, manifest["dsmBuild"], manifest["products"]
    return (files, manifest["dsmBuild"]) if with_build else files

def nas_groups(tag, build, qnap=True):
    require(type(build) is int and 0 < build < 2**31, "Invalid DSM build")
    v = numeric(tag)
    groups = {
        "dsm":dict(amd64=f"Happy-{v}-{build}-x86_64.spk", arm64=f"Happy-{v}-{build}-armv8.spk"),
        "fnos":dict(amd64=f"Happy-{v}-x86{'' if fnos_signed(tag) else '-unsigned'}.fpk"),
    }
    if qnap:
        groups["qnap"] = dict(amd64=f"Happy_{v}_x86_64.qpkg", arm64=f"Happy_{v}_arm_64.qpkg")
    return groups


def nas_names(tag, build, qnap=True):
    names = {n for group in nas_groups(tag, build, qnap).values() for n in group.values()} | {
        "dsm-pair.json", "fnos.json", "Happy.lock.json"}
    if qnap:
        names.add("qnap-pair.json")
    return names


def check_fnos(folder, name, identity, binary, archive, bundle, proposal, *, signed=False):
    # The NAS artifact also carries DSM/QNAP files. Isolate just the fixed
    # trio so the stock verifier can keep its closed-directory contract.
    root = Path(__file__).resolve().parents[1]
    verifier = runpy.run_path(str(root/"packaging/native/fnos/verify-fpk.py"))
    with tempfile.TemporaryDirectory() as tmp:
        private = Path(tmp)
        for item, limit in (("fnos.json", 64 << 10), ("Happy.lock.json", 4 << 20),
                            (name, verifier["builder"]["LIMIT"])):
            regular(folder/item, limit)
            with (folder/item).open("rb") as src, (private/item).open("xb") as dst:
                os.fchmod(dst.fileno(), 0o600)
                shutil.copyfileobj(src, dst)
        try:
            checked = verifier["verify_received"](str(private), sha(private/"fnos.json"),
                                                   include_native_archive=True, signed=signed)
            # The transported FPK lock only claims an archive digest. Re-project
            # the separately pinned native distribution with the producer's
            # input and expanded-size limits, never extracting or running files.
            project = verifier["project"]
            regular(bundle, 128 << 20)
            native = project["reviewed"](bundle, archive, 128 << 20)
            tree, files, _ = project["project_native"](native, identity["sourceCommit"])
            del native
            lock = record(private/"Happy.lock.json")["members"]
            expected = {k:dict(mode=mode, bytes=len(data), sha256=project["digest"](data))
                        for k, (data,mode) in files.items()}
            require(tree == identity["sourceTree"] and expected == {
                k:v for k,v in lock.items() if k.startswith(("app/share/", "app/bin/"))},
                "fnOS distribution differs from native inputs")
            require(proposal == dict(archive=archive, small=lock["ICON.PNG"]["sha256"],
                                     large=lock["ICON_256.PNG"]["sha256"]), "fnOS proposal differs")
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError,
                OverflowError, tarfile.TarError, EOFError, zlib.error) as exc:
            raise ValueError("Unverified fnOS handoff") from exc
        require(checked["signed"] is signed and checked["filename"] == name
                and checked["version"] == numeric(identity["version"])
                and checked["source"] == identity["sourceCommit"] and checked["tree"] == identity["sourceTree"]
                and checked["happySHA256"] == binary and checked["nativeArchiveSHA256"] == archive,
                "Wrong fnOS input")
        return {name:checked["sha256"], "Happy.lock.json":checked["lockSHA256"],
                "fnos.json":checked["receiptSHA256"]}


def dsm_readback_profile(stage=None):
    if stage is None:
        root = Path(__file__).resolve().parents[1]
        stage = runpy.run_path(str(root/"packaging/native/synology/prepare-stage.py"))
    spk = stage["SPK"]
    return dict(profile=stage["READBACK_PROFILE"],
                members={name:spk.pinned(raw) for name, _,raw in stage["readback_members"]()})


def check_dsm(path, pin, identity, arch, binary, status, *, readback_profile=None):
    # No extraction, callbacks or producer paths. Reconstruct this run's exact
    # proposal from the transported files and the independently checked ELF pin.
    root = Path(__file__).resolve().parents[1]
    directory = root/"packaging/native/synology"
    stage = runpy.run_path(str(directory/"prepare-stage.py"))
    spk = stage["SPK"]
    try:
        reviews, build = status["reviews"]["dsm"], status["dsmBuild"]
        content = spk.read_pinned_archive(path, pin, generated=True)
        require(spk.envelope_digest(content) == pin, "Noncanonical DSM envelope")
        doc = dict(format=spk.FORMAT, package="Happy", version=f'{numeric(identity["version"])}-{build}',
                   minimumDSM="7.0-40314", dsmArch={"amd64":"x86_64","arm64":"armv8"}[arch], elfArch=arch,
                   revision=identity["sourceCommit"], tree=identity["sourceTree"], binarySHA256=binary,
                   files={k:spk.pinned(raw) for k, (_,raw) in content.items()})
        require(set(reviews) == set(ARCHES) and reviews[arch] == dict(
            proposal=doc, sha256=spk.pinned(stage["encode"](doc))), "DSM review differs")
        spk.validate_stage(content, doc)
        versioned, lifecycle = spk.predecessor_lifecycle(content, doc)
        require(versioned and lifecycle == spk.pinned(spk.regular_at(
            directory/"lifecycle.py", None, spk.META.MAX_INPUT)), "Expected current DSM lifecycle")
        readback = {}
        if "dsmReadback" in status:
            profile = readback_profile if readback_profile is not None else dsm_readback_profile(stage)
            require(status["dsmReadback"] == profile["profile"], "Unknown DSM staged readback profile")
            readback = spk.sealed_readback_members(profile)
        spk.validate_payload(content["package.tgz"][1], doc, generated_lifecycle=lifecycle,
                             current_maintenance=stage["current_maintenance_pins"](), current_readback=readback)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError,
            OverflowError, tarfile.TarError, EOFError, zlib.error) as exc:
        raise ValueError("Unverified DSM handoff: "+arch) from exc


# Offline equivalent of current_guard for the automatic, vendor-only QDK
# profile. Regenerate only from the pinned upstream installer and these exact
# sources. Never trust an installer digest supplied by the transported pair.
def release_guard_pin(pair):
    guard = pair["builder"].guard
    root = pair["HERE"]
    require((guard.INSTALLER_SHA256, sha(root/"prepare-fresh-qinstall.py"), sha(root/"fresh-install-guard.sh")) == (
        "273f0f46fc18620680e67d6096c59fc8cbe81359877147045a424d7d79dd86b1",
        "9a56688f38d900bffe7d4ab9cd27a2b94de9785f686cbb83d0fdc35eee264403",
        "7f8f830c2d5dc22ff2c2fabdea5762da5c50afe0fc1d5b839a8661a0c57b8fe0"),
        "QNAP guard inputs changed: review patch_approved with the pinned QDK and refresh release guard pins")
    return "ec011e2bc6bdb0eeeb8bc4a423040c0b23c2879a9ca2e0ee3167881bd5533f76"


def check_qnap(folder, identity, products, status, pins):
    root = Path(__file__).resolve().parents[1]
    pair = runpy.run_path(str(root/"packaging/native/qnap/build-pair.py"))
    installer = release_guard_pin(pair)
    check, qdk = pair["check"], pair["qdk"]
    targets = pair["prepare"]["TARGETS"]
    version = numeric(identity["version"])
    source = dict(source=identity["sourceCommit"], tree=identity["sourceTree"], binaries=products)
    try:
        reviews = status["reviews"]["qnap"]
        require(set(reviews) == set(targets), "Expected both QNAP proposals")
        records = {}
        for target, arch in targets.items():
            # Recreate prepare-native-pair's original field order, not the
            # recursively sorted representation in nas-status.json.
            item = reviews[target]
            doc = item["proposal"]
            expected = dict(format=qdk.FORMAT, revision=source["source"], tree=source["tree"],
                            qdkArch=target, version=version, minimumQTS=doc["minimumQTS"],
                            storage=qdk.STORAGE, files={k:doc["files"][k] for k in qdk.LIMITS})
            require(set(item) == {"proposal","sha256"} and expected == doc, "Wrong QNAP profile")
            records[arch] = qdk.review_bytes(pair["native"].json_bytes(expected), item["sha256"])
        # Only locally selected names enter the private three-file verifier.
        with tempfile.TemporaryDirectory() as temp:
            private = Path(temp)
            for name, digest in pins.items():
                limit = 65536 if name == "qnap-pair.json" else 142 << 20
                raw = qdk.read_regular(folder/name, None, limit)
                require(qdk.digest(raw) == digest, "QNAP artifact changed")
                with (private/name).open("xb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(raw)
                del raw
            rows, proof, snapshot = check["received_qnap"](
                private/"qnap-pair.json", pins["qnap-pair.json"], source, verify=True)
            check["qdk_pair"](proof)
            pair["reviewed_profile"](records, proof)
            pair["verify_guard_pin"](installer, rows, snapshot, records)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError,
            OverflowError, tarfile.TarError, EOFError, zlib.error) as exc:
        raise ValueError("Unverified QNAP handoff") from exc


def check_nas(identity, folder, products, base, publish, status, *, desktop=None, dsm_readback=None):
    build = status["dsmBuild"]
    tag = identity["version"]
    names = {p.name for p in folder.iterdir()}
    require(names <= nas_names(tag, build, qnap=not partial_nas(tag)) | {"nas-status.json"},
            "Unexpected NAS files")
    result = {}
    for platform, builds in nas_groups(tag, build, qnap=not partial_nas(tag)).items():
        receipt = "fnos.json" if platform == "fnos" else platform+"-pair.json"
        group = set(builds.values()) | {receipt}
        if platform == "fnos":
            group.add("Happy.lock.json")
        if not publish and names.isdisjoint(group):
            continue
        require(group <= names, "Incomplete NAS set: "+platform)
        if platform == "fnos":
            bundle = f"happy-native-{tag}-linux-amd64.tar.gz"
            require(desktop is not None and isinstance(status.get("reviews"), dict), "Missing fnOS inputs")
            result.update(check_fnos(folder, builds["amd64"], identity, products["amd64"],
                                     base["files"][bundle], desktop/bundle, status["reviews"].get("fnos"),
                                     signed=fnos_signed(tag)))
            continue
        row = record(folder/receipt)
        require(row["source"] == identity["sourceCommit"] and row["tree"] == identity["sourceTree"]
                and row["binaries"] == {arch:products[arch] for arch in builds}
                and len(row["artifacts"]) == len(builds), "Wrong NAS source or architecture")
        remaining = builds.copy()
        for item in row["artifacts"]:
            arch = item["architecture"]
            name = remaining.pop(arch)
            require(item["platform"] == platform and Path(item["path"]).name == name, "Wrong NAS asset")
            if platform == "dsm":
                check_dsm(folder/name, item["sha256"], identity, arch, products[arch], status,
                          readback_profile=dsm_readback)
            else:
                require(item["sha256"] == sha(folder/name), "Wrong NAS asset")
            result[name] = item["sha256"]
        result[receipt] = sha(folder/receipt)
        if platform == "qnap":
            check_qnap(folder, identity, products, status, {name:result[name] for name in group})
    return result

FINAL_RELEASE_API_TIMEOUT = 45


def api(endpoint, payload=None, method=None, *, timeout=None):
    args = ["gh", "api", endpoint]
    if payload is not None:
        args += ["--method",method or "POST","--input","-"]
    return json.loads(subprocess.check_output(args, input=json.dumps(payload).encode() if payload is not None else None,
                                              **({"timeout": timeout} if timeout is not None else {})))


def remote_guard(identity, *, timeout=None, require_current_default=False):
    e = os.environ
    tag = identity["version"]
    numeric(tag)
    source_commit = identity["sourceCommit"]

    def object_id(value):
        return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) and value != "0"*40

    require(object_id(source_commit), "Invalid release source commit")
    require(e["GITHUB_REPOSITORY"] == "huluohu/Happy" and (e["GITHUB_EVENT_NAME"] == "push" or (e["GITHUB_EVENT_NAME"] == "workflow_dispatch" and e.get("GITHUB_ACTOR") == "github-actions[bot]"))
            and e.get("NEW_RELEASE_TAG") == "true"
            and e["GITHUB_REF"] == "refs/tags/"+tag, "New version tag push required")
    repo = "repos/"+e["GITHUB_REPOSITORY"]
    from urllib.parse import quote
    default = quote(e["DEFAULT_BRANCH"], safe="")

    def read(endpoint):
        return api(endpoint, timeout=timeout) if timeout is not None else api(endpoint)

    if require_current_default:
        metadata = read(repo)
        require(isinstance(metadata, dict) and metadata.get("full_name") == e["GITHUB_REPOSITORY"]
                and metadata.get("default_branch") == e["DEFAULT_BRANCH"], "Release default branch changed")
    branch = read(repo+"/branches/"+default)
    require(isinstance(branch, dict), "Invalid default branch response")
    commit = branch.get("commit")
    require(isinstance(commit, dict) and object_id(commit.get("sha")), "Invalid default branch commit")
    relation = read(repo+"/compare/"+source_commit+"..."+commit["sha"]+"?per_page=1")
    require(isinstance(relation, dict) and relation.get("status") in ("identical","ahead"),
            "Release is no longer on the default branch")
    ref = read(repo+"/git/ref/tags/"+tag)
    require(isinstance(ref, dict) and ref.get("ref") == "refs/tags/"+tag, "Remote tag name differs")
    target = ref.get("object")
    require(isinstance(target, dict) and target.get("type") in ("commit", "tag") and object_id(target.get("sha")),
            "Invalid remote tag object")
    if target["type"] == "tag":
        annotated = read(repo+"/git/tags/"+target["sha"])
        target = annotated.get("object") if isinstance(annotated, dict) else None
    require(isinstance(target, dict) and target.get("type") == "commit" and target.get("sha") == source_commit,
            "Remote tag changed")
    return repo


def require_source_ci(repo, branch, source):
    from urllib.parse import urlencode

    failure = "Release requires successful default-branch push CI for the exact source"

    def read(endpoint):
        try:
            response = api(endpoint)
        except (OSError, ValueError, subprocess.SubprocessError):
            raise ValueError(f"{failure}: cannot read GitHub Actions") from None
        require(type(response) is dict, f"{failure}: invalid GitHub Actions response")
        return response

    query = urlencode(dict(event="push", branch=branch, head_sha=source, per_page=2))
    route = f"{repo}/actions/workflows/ci.yml/runs?{query}"

    def current():
        result = read(route)
        rows = result.get("workflow_runs")
        # Do not filter on status or silently choose among duplicate runs.
        require(type(result.get("total_count")) is int and result["total_count"] == 1
                and type(rows) is list and len(rows) == 1 and type(rows[0]) is dict,
                f"{failure}: expected one matching workflow run")
        row = rows[0]
        require(all(type(row.get(k)) is int and row[k] > 0 for k in ("id", "run_attempt"))
                and row.get("path") == ".github/workflows/ci.yml"
                and row.get("event") == "push" and row.get("head_branch") == branch
                and row.get("head_sha") == source
                and all(type(row.get(k)) is dict and row[k].get("full_name") == repo.removeprefix("repos/")
                        for k in ("repository", "head_repository")),
                f"{failure}: workflow run identity differs")
        require(row.get("status") == "completed" and row.get("conclusion") == "success",
                f"{failure}: the matching run has not passed")
        return row["id"], row["run_attempt"]

    run_id, attempt = current()
    status = read(f"{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
    jobs = status.get("jobs")
    require(type(jobs) is list and type(status.get("total_count")) is int
            and len(jobs) == status["total_count"] and all(type(job) is dict for job in jobs),
            f"{failure}: incomplete job list for the matching attempt")
    checks = [job for job in jobs if job.get("name") == "checks"]
    expected = dict(run_id=run_id, run_attempt=attempt, head_sha=source, head_branch=branch,
                    status="completed", conclusion="success")
    require(len(checks) == 1 and all(type(checks[0].get(k)) is type(v) and checks[0][k] == v
                                     for k, v in expected.items()),
            f"{failure}: required checks did not pass for the matching attempt")
    require(current() == (run_id, attempt), f"{failure}: the matching attempt changed")


def upload(repo, number, path):
    import http.client
    regular(path)
    conn = http.client.HTTPSConnection("uploads.github.com", timeout=180)
    try:
        with path.open("rb") as data:
            conn.request("POST", f"/{repo}/releases/{number}/assets?name={path.name}", data,
                         {"Authorization":"Bearer "+os.environ["GH_TOKEN"], "Content-Type":"application/octet-stream",
                          "Content-Length":str(path.stat().st_size), "User-Agent":"happy-release"})
            resp = conn.getresponse()
            require(resp.status == 201, "Upload not confirmed: "+path.name)
            require(json.loads(resp.read())["name"] == path.name, "Unexpected remote name")
    finally:
        conn.close()


def hub_repository():
    return runpy.run_path(str(Path(__file__).with_name("docker-hub.py")))["repository"](os.environ.get("HUB", ""))


def require_public_hub_repository(target):
    import http.client

    # Only repository metadata, not the registry's immutable version tag.
    namespace, name = target.split("/")
    limit = 256 * 1024
    error = "Cannot verify the configured Docker Hub repository is public; no release writes sent"
    def unique_object(pairs):
        fields = dict(pairs)
        require(len(fields) == len(pairs), f"{error} (ambiguous JSON)")
        return fields

    conn = http.client.HTTPSConnection("hub.docker.com", timeout=10)
    try:
        conn.request("GET", f"/v2/namespaces/{namespace}/repositories/{name}",
                     headers={"Accept": "application/json", "User-Agent": "happy-release"})
        response = conn.getresponse()
        require(response.status == 200, f"{error} (HTTP {response.status})")
        body = response.read(limit + 1)
        require(len(body) <= limit, error)
        result = json.loads(body, object_pairs_hook=unique_object)
    except (OSError, http.client.HTTPException, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(error) from exc
    finally:
        conn.close()
    require(type(result) is dict and result.get("namespace") == namespace
            and result.get("name") == name and result.get("is_private") is False, error)


def distribution_links(identity, final, *, native_only=False):
    """Build the same draft and public text. Never derive it from a later receipt."""
    tag, revision = identity["version"], identity["sourceCommit"]
    numeric(tag)
    require(isinstance(revision, str) and re.fullmatch(r"[0-9a-f]{40}", revision),
            "Expected a full release source commit")
    feed = os.environ.get("FEED", "")
    require(SHA.fullmatch(feed), "Expected a signed feed digest")
    require(not native_only or tag in {"v0.1.2", "v0.1.3"}, "Native-only publication scope differs")
    if not native_only:
        hub = hub_repository()
        oci = os.environ.get("OCI", "")
        require(re.fullmatch(r"sha256:[a-f0-9]{64}", oci), "Expected an OCI index digest")
        image = f"docker.io/{hub}@{oci}"
    github = "https://github.com/huluohu/Happy"
    readme = f"{github}/blob/{revision}/README.md"
    guide = f"{readme}#docker-快速启动"
    source_archive = f"{github}/archive/{revision}.tar.gz"
    linux_guide = f"{readme}#linux-原生快速启动"
    openwrt_guide = f"{github}/blob/{revision}/packaging/native/openwrt-procd/README.md#为一台设备准备软件源"
    commit = os.environ.get("PLANNED_FEED_COMMIT", "")
    require(re.fullmatch(r"[0-9a-f]{40}", commit) and commit != "0"*40, "Missing planned OpenWrt feed commit")
    raw = "https://raw.githubusercontent.com/huluohu/Happy/"
    base = raw + "openwrt-feed/" + tag
    frozen = raw + commit + "/" + tag
    if final:
        if not native_only:
            require(os.environ.get("PUBLISHED_REF_SHA256") == hashlib.sha256(image.encode("ascii")).hexdigest()
                    and os.environ.get("PUBLISHED_OCI") == oci,
                    "Docker Hub readback missing or different from the draft")
        require(os.environ.get("PUBLISHED_FEED_URL") == base and os.environ.get("PUBLISHED_FEED") == feed
                and os.environ.get("PUBLISHED_FEED_COMMIT") == commit,
                "OpenWrt feed readback missing or different from the draft")
    docker_links = ("\n\nDocker Hub image is not part of this publication.\n" if native_only else (
        f"\n\n### Docker Hub · Linux amd64 / arm64\n\n```sh\ndocker pull {image}\n```\n\n"
        f"For a fresh install with separate app data and file storage, follow the [first-install guide]({guide}) "
        f"using the [source archive for this build]({source_archive}). Use version `{tag}` and the exact "
        "index reference above. Pulling the image does not create the volumes or enroll an owner.\n"))
    return (docker_links +
        f"\n### Linux installation\n\nSee [portable and systemd installation]({linux_guide}).\n"
        f"\n### OpenWrt · {tag}\n\n"
        f"Follow [OpenWrt software source setup]({openwrt_guide}) for your firmware and architecture. "
        "Verify the operator keys independently before installing.\n\n"
        "| Architecture | 25.12 APK index | 24.10 opkg source |\n"
        "| --- | --- | --- |\n"
        + "".join(f"| {arch} | [packages.adb]({base}/25.12/{arch}/packages.adb) | "
                  f"`src/gz happy {base}/24.10/{arch}` |\n" for arch in ("x86_64", "aarch64_generic"))
        + "\nExact feed commit (not the source code commit):\n\n"
        + "".join(f"- {arch}: [packages.adb]({frozen}/25.12/{arch}/packages.adb); "
                  f"`src/gz happy {frozen}/24.10/{arch}`\n" for arch in ("x86_64", "aarch64_generic"))
        + f"\nSigned feed inventory SHA-256: `{feed}`"
    )


def download_url(tag, name):
    # Formal releases are restricted by remote_guard to this repository.
    # Only supported numeric tags and sealed ASCII asset names are passed.
    return f"https://github.com/huluohu/Happy/releases/download/{tag}/{name}"


def native_downloads(tag, files):
    """Direct Release assets, not package repository or installation claims."""
    v = numeric(tag)
    expected = scoped_linux_names(tag) | router_names(tag, signed=True) | {"SHA256SUMS.release", "release.json"}
    require(expected <= files.keys(), "Missing sealed native download")

    def link(name):
        require(name in expected, "Unexpected native download")
        return f"[{name}]({download_url(tag,name)})"

    platforms = "Linux and OpenWrt" if core_release(tag) else "Linux, macOS and OpenWrt"
    mac_row = "" if core_release(tag) else (
        f"| macOS portable | {link(f'happy-{tag}-darwin-amd64.tar.gz')} | {link(f'happy-{tag}-darwin-arm64.tar.gz')} |\n"
    )
    systemd_note = ("The Linux systemd packages support fresh installation and same-release restart. "
                    "They do not upgrade, migrate, or roll back an existing installation.\n\n"
                    if core_release(tag) else "")
    return (
        f"\n\n### {platforms} downloads · {tag}\n\n"
        "| Package | x86-64 | ARM64 |\n"
        "| --- | --- | --- |\n"
        f"| Linux portable | {link(f'happy-{tag}-linux-amd64.tar.gz')} | {link(f'happy-{tag}-linux-arm64.tar.gz')} |\n"
        f"| Linux systemd | {link(f'happy-native-{tag}-linux-amd64.tar.gz')} | {link(f'happy-native-{tag}-linux-arm64.tar.gz')} |\n"
        f"{mac_row}"
        f"| OpenWrt 25.12 APK | {link(f'happy-{v}-r0-x86_64.apk')} | {link(f'happy-{v}-r0-aarch64_generic.apk')} |\n"
        f"| OpenWrt 24.10 IPK | {link(f'happy_{v}-r0_x86_64.ipk')} | {link(f'happy_{v}-r0_aarch64_generic.ipk')} |\n\n"
        f"{systemd_note}"
        "OpenWrt public keys (approve each fingerprint through an independent trusted channel before import): "
        + " · ".join(link(name) for name in sorted(OPENWRT_PUBLIC)) + ".\n"
        "IPK authenticity is verified through the signed feed index. "
        f"Verify downloads against {link('SHA256SUMS.release')} for this tag. Release manifest: {link('release.json')}. "
        "Its Linux installer helper checksums are build observations, not independent installation approval."
    )


def nas_downloads(tag, build, files):
    qnap = not partial_nas(tag)
    groups = nas_groups(tag, build, qnap)

    def link(name):
        require(name in files, "Missing sealed NAS download: "+name)
        return f"[{name}]({download_url(tag,name)})"

    qnap_row = (f"| QNAP QTS | {link(groups['qnap']['amd64'])} | {link(groups['qnap']['arm64'])} | {link('qnap-pair.json')} |\n"
                if qnap else "")
    return (
        f"\n\n### NAS · {tag}\n\n"
        + ("The fnOS package carries the fnOS developer signature; the Synology package is unsigned."
           if fnos_signed(tag) else "All NAS packages are unsigned.")
        + (" QNAP is for fresh installations only." if qnap else "") +
        " These downloads do not certify device compatibility or upgrades.\n\n"
        "| Platform | x86-64 | ARM64 | Verification files |\n"
        "| --- | --- | --- | --- |\n"
        f"| Synology DSM 7 | {link(groups['dsm']['amd64'])} | {link(groups['dsm']['arm64'])} | {link('dsm-pair.json')} |\n"
        + qnap_row +
        f"| fnOS | {link(groups['fnos']['amd64'])} | — | {link('fnos.json')} · {link('Happy.lock.json')} |\n\n"
    )


def verify_remote(row, number, tag, body, files, *, draft_subset=False):
    conflict = "Remote release differs or incomplete. Inspect it manually; no overwrite or deletion."
    require(type(number) is int and number > 0 and isinstance(row, dict)
            and type(row.get("id")) is int and row["id"] == number
            and row.get("name") == "Happy "+tag and row.get("tag_name") == tag
            and row.get("body") == body and type(row.get("draft")) is bool
            and row.get("prerelease") is False and isinstance(row.get("assets"), list), conflict)
    confirmed = set()
    for asset in row["assets"]:
        require(isinstance(asset, dict) and isinstance(asset.get("name"), str), conflict)
        name = asset["name"]
        require(name in files and name not in confirmed and asset.get("state") == "uploaded"
                and asset.get("digest") == "sha256:"+files[name]
                and (row["draft"] or asset.get("browser_download_url") == download_url(tag,name)), conflict)
        confirmed.add(name)
    missing = set(files) - confirmed
    require(not missing or (draft_subset and row["draft"]), conflict)
    return missing

def require_docker_native_products(expected, observed):
    require(type(expected) is dict and set(expected) == set(ARCHES)
            and all(isinstance(pin, str) and SHA.fullmatch(pin) and pin != "0"*64 for pin in expected.values())
            and len(set(expected.values())) == 2, "Missing sealed native Linux product pins")
    require(observed == ":".join(expected[arch] for arch in ARCHES),
            "Docker Hub did not verify the same released native Linux products")


def publish_assets(identity, folder, pin, number=None, *, stcp=False, https=None, native_only=False):
    require(os.environ.get("HAPPY_RELEASE_ENABLED") == "true", "Set HAPPY_RELEASE_ENABLED=true in happy-release")
    files, build, native = sealed(identity, folder, pin, stcp=stcp, https=https,
                                  with_build=True, with_products=True)
    if not native_only:
        require_docker_native_products(native, os.environ.get("PREPARED_OCI_PRODUCTS", ""))
        if number is not None:
            require_docker_native_products(native, os.environ.get("PUBLISHED_OCI_PRODUCTS", ""))
    tag = identity["version"]
    links = distribution_links(identity, number is not None, native_only=native_only)
    repo = remote_guard(identity)

    def recheck_before_write():
        require(remote_guard(identity) == repo, "Release repository changed")
        # A rerun can replace the successful attempt observed at planning.
        # This is a fresh read before each write, not a cross-service transaction.
        require_source_ci(repo, os.environ["DEFAULT_BRANCH"], identity["sourceCommit"])

    releases = repo+"/releases"
    scope_note = (
        "Linux: portable + systemd. OpenWrt: signed APK / signed IPK feed.\n"
        "NAS and macOS packages are not included in this version.\n"
        if core_release(tag) else
        "Linux: portable + systemd. macOS: portable. OpenWrt: signed APK / signed IPK feed.\n"
    )
    body = (f"Source: {identity['sourceCommit']}\nSHA256SUMS.release: {pin}\n"
            f"{scope_note}" + ("" if native_only else "Docker images are distributed separately."))
    if stcp:
        body += "\nOptional Linux managed-STCP helpers (amd64 and arm64): unsigned, not enabled by default."
    if https is not None:
        body += https_links(tag, files)
    body += native_downloads(tag, files)
    if not core_release(tag):
        body += nas_downloads(tag, build, files)
    body += links
    final = number is not None
    created = False
    if not final:
        if not native_only:
            require_public_hub_repository(hub_repository())
        pages = json.loads(subprocess.check_output(["gh","api","--paginate","--slurp",releases+"?per_page=100"]))
        prior = [r for page in pages for r in page if r["tag_name"] == tag]
        require(len(prior) <= 1, "Duplicate release tag")
        if prior:
            number = prior[0]["id"]
        else:
            recheck_before_write()
            draft = api(releases, dict(tag_name=tag, name="Happy "+tag, target_commitish=identity["sourceCommit"],
                                       body=body, draft=True, prerelease=False))
            number = draft["id"]
            require(draft.get("draft") is True and draft.get("assets") == [], "Unexpected draft")
            verify_remote(draft, number, tag, body, files, draft_subset=True)
            created = True
            print("Created private draft", number, flush=True)
    require(type(number) is int and number > 0, "Invalid release ID")
    route = releases+"/"+str(number)
    row = api(route)
    missing = verify_remote(row, number, tag, body, files, draft_subset=not final)
    if created:
        require(row["draft"] and missing == set(files), "New draft readback differs; no uploads sent")
    if missing:
        # A failed upload may leave a starter asset, which cannot pass the subset check.
        # Never remove or replace it. Resume only entries that were genuinely absent.
        for name in sorted(missing):
            recheck_before_write()
            upload(repo, number, folder/name)
            missing.remove(name)
            row = api(route)
            observed = verify_remote(row, number, tag, body, files, draft_subset=True)
            require(row["draft"] and observed == missing, "Draft changed during upload; no further uploads sent")
    if final and row["draft"]:
        recheck_before_write()
        try:
            row = api(route, {"draft":False}, "PATCH", timeout=FINAL_RELEASE_API_TIMEOUT)
        except subprocess.TimeoutExpired:
            # The original process may have sent its request before stalling.
            # Read the already known release once, never repeat its mutation.
            try:
                row = api(route, timeout=FINAL_RELEASE_API_TIMEOUT)
                verify_remote(row, number, tag, body, files)
                require(row["draft"] is False, "Release is still private")
                require(remote_guard(identity, timeout=FINAL_RELEASE_API_TIMEOUT) == repo, "Release repository changed")
            except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
                raise ValueError("GitHub Release publication outcome unconfirmed. No repeat or rollback was attempted. "
                                 "Inspect the original release ID before retrying.") from None
        else:
            verify_remote(row, number, tag, body, files)
            row = api(route, timeout=FINAL_RELEASE_API_TIMEOUT)
            verify_remote(row, number, tag, body, files)
    require(not final or not row["draft"], "Release is still private")
    print("Verified draft" if row["draft"] else "Verified published release",number,pin)
    return number


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("operation", choices=("validate","inventory","collect","draft","publish","verify-formal-nas-source"))
    parser.add_argument("tag")
    args = parser.parse_args()
    identity = source(args.tag)
    e = os.environ
    automated = e["GITHUB_EVENT_NAME"] == "workflow_dispatch" and e.get("GITHUB_ACTOR") == "github-actions[bot]" and e.get("NEW_RELEASE_TAG") == "true"
    publishing = automated or e["GITHUB_EVENT_NAME"] == "push"
    native_only = publishing and args.tag in {"v0.1.2", "v0.1.3"} and args.operation in ("validate", "draft", "publish") and (
        subprocess.check_output(["git", "show", "-s", "--format=%B", identity["sourceCommit"]], text=True).partition("\n")[0]
        == "Release native " + args.tag)
    if args.operation == "verify-formal-nas-source":
        require(e.get("GITHUB_REF_TYPE") == "tag" and (automated or (e.get("EVENT_CREATED") == "true"
                and e.get("EVENT_DELETED") == "false")), "Only a newly created version tag can prepare formal NAS packages")
        # Formal packaging may start or resume long after the plan passed.
        # This read-only guard does not read vendor inputs or replace the CI gate.
        remote_guard(identity, timeout=45, require_current_default=True)
        return
    directory = Path(e["RUNNER_TEMP"])
    output = directory/"downloads"
    if args.operation in ("collect","draft","publish"):
        require(e.get("STCP") in ("off","on"), "No explicit release plan")
        selected = e["STCP"] == "on"
        require(e.get("HTTPS_PAIR") in ("off", "on"), "Missing Linux HTTPS plan")
        https = e["HTTPS_PAIR"] == "on"
    if args.operation == "validate":
        if publishing:
            require(automated or (e.get("EVENT_CREATED") == "true" and e.get("EVENT_DELETED") == "false"),
                    "Only a newly created version tag can publish")
            if not core_release(args.tag):
                nas_plan(identity, e.get("NAS", ""))
            repo = remote_guard(identity)
            subprocess.run(["git","merge-base","--is-ancestor","HEAD","refs/remotes/origin/"+e["DEFAULT_BRANCH"]], check=True)
            require_source_ci(repo, e["DEFAULT_BRANCH"], identity["sourceCommit"])
        else:
            require(e["GITHUB_EVENT_NAME"] == "workflow_dispatch"
                    and e["GITHUB_REF"] == "refs/heads/"+e["DEFAULT_BRANCH"], "Dry run from default branch only")
        if core_release(args.tag):
            result = "version="+args.tag+"\nhttps=off\nstcp=off\nnas=off"
        else:
            result = "version="+args.tag+"\nhttps="+https_plan(identity, e.get("HAPPY_LINUX_HTTPS_RELEASE", ""))+"\nstcp="+stcp_plan(identity,e.get("HAPPY_STCP_RELEASE",""))+"\nnas=on"
            result += "\nfnos_signed="+("true" if fnos_signed(args.tag) else "false")
        result += "\nnative_only="+("true" if native_only else "false")
        if publishing and not native_only:
            result += "\nhub="+hub_repository()
    elif args.operation == "inventory":
        return inventory(identity, Path("bin/packages"))
    elif args.operation == "collect":
        require(selected == bool(e.get("STCP_PINS")), "Inconsistent STCP selection")
        ids = (e["DESKTOP"], e.get("HTTPS_ID", ""))
        approved = e.get("HTTPS_APPROVED", "")
        require(bool(ids[1]) == https and (https or not approved), "Inconsistent HTTPS selection")
        context = https_collect(identity, directory/"desktop", directory/"https", ids, approved,
                                publishing) if https else None
        raw_handoff = e.get("LINUX_HANDOFF", "")
        require(0 < len(raw_handoff) <= 4096, "Missing same-run Linux helper review")
        helpers = json.loads(raw_handoff, object_pairs_hook=unique)
        restart_id = e.get("LINUX_RESTART_ID", "")
        require((not restart_id and not core_release(args.tag)) or
                (core_release(args.tag) and re.fullmatch(r"[1-9][0-9]{0,14}", restart_id)
                 and restart_id != ids[0]), "Missing or unexpected Linux restart artifact")
        result = "seal="+gather(identity, directory/"desktop", directory/"router", directory/"nas",
                                output, publishing, linux_handoff=helpers,
                                stcp=(directory/"stcp",e["STCP_PINS"]) if selected else None, https=context,
                                restart=directory/"linux-restart" if restart_id else None)
        if context:
            result += "\nhttps_context="+context
    else:
        context = e.get("HTTPS_CONTEXT") or None
        require(https == bool(context), "Inconsistent reviewed HTTPS selection")
        ident = int(e["DRAFT_ID"]) if args.operation == "publish" else None
        result = "release_id="+str(publish_assets(identity, output, e["SEAL"], ident, stcp=selected, https=context, native_only=native_only))
    with open(e["GITHUB_OUTPUT"],"a") as f:
        print(result, file=f)


if __name__ == "__main__":
    main()
