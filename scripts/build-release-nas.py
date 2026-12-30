#!/usr/bin/env python3
"""Build NAS assets from this checkout's verified native products. Never sign or upload."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / "packaging/native"
native = runpy.run_path(str(ROOT / "scripts/native-packages.py"))
sha, read, need = (native[key] for key in ("digest", "closed_json", "require"))
DSM = {"amd64": "x86_64", "arm64": "armv8"}
QNAP = {"amd64": "x86_64", "arm64": "arm_64"}
QDK_URL = "https://github.com/qnap-dev/QDK/releases/download/v2.5.4/qdk_2.5.4_amd64.deb"
FNPACK_URL = "https://static2.fnnas.com/fnpack/fnpack-1.3.4-linux-amd64"
FNOS = runpy.run_path(str(NATIVE / "fnos/build-fpk.py"))
FNPACK = FNOS["FNPACK"]
QDK = runpy.run_path(str(NATIVE / "qnap/prepare-qdk-project.py"))


PNG = runpy.run_path(str(ROOT/"scripts/prepare-nas-icons.py"))
ICON_SIZES = {name: size for size, names in PNG["SIZES"].items() for name in names}
ICON_LIMIT = 128 << 10
DSM_READBACK = "staged-media-v2-read-only"
bounded = runpy.run_path(str(NATIVE/"synology/build-input-preflight.py"))["read_bounded"]


def review_pngs(directory):
    # Only the four known, locally rendered PNGs. No file glob, review URL
    # or external lifecycle input may contribute bytes to this section.
    result = {}
    for name, size in ICON_SIZES.items():
        raw, _ = bounded(None, directory/name, maximum=ICON_LIMIT)
        PNG["validate"](raw, size)
        result[name] = base64.b64encode(raw).decode("ascii")
    return result


def fnos_review_project(path, source, version, proposal, product):
    maximum = 256 << 10
    raw, _ = bounded(None, path, maximum=maximum)
    need(0 < len(raw) <= maximum, "invalid fnOS review lock size")
    lock = json.loads(raw)
    need(type(lock) is dict and set(lock) == {
        "format", "sourceCommit", "sourceTree", "archiveSHA256", "version", "members",
    } and raw == (json.dumps(lock, sort_keys=True, indent=2)+"\n").encode()
         and lock["format"] == "happy-fnos-project-v1"
         and lock["sourceCommit"] == source["sourceCommit"]
         and lock["sourceTree"] == source["sourceTree"]
         and lock["archiveSHA256"] == proposal["archive"] and lock["version"] == version,
         "fnOS review lock differs from this build")
    members = lock["members"]
    need(type(members) is dict and 3 <= len(members) <= 2048, "invalid fnOS review member roster")
    for name, info in members.items():
        need(len(name) <= 255 and "\\" not in name
             and not any(ord(char) < 32 or ord(char) == 127 for char in name)
             and all(part not in {"", ".", ".."} for part in name.split("/"))
             and type(info) is dict and set(info) == {"sha256", "bytes", "mode"}
             and type(info["sha256"]) is str and re.fullmatch("[a-f0-9]{64}", info["sha256"])
             and type(info["bytes"]) is int and 0 <= info["bytes"] <= (128 << 20)
             and type(info["mode"]) is int and info["mode"] in (0o644, 0o755),
             "invalid fnOS review member")
    # A well-formed preview lock must describe the exact version's operating
    # controls, not merely the same native executable and artwork.
    expected_controls = {name: dict(mode=mode, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
                         for name, (data, mode) in FNOS["project"]["package_owned"](version).items()}
    controls = {name: info for name, info in members.items()
                if name == "manifest" or name.startswith(("cmd/", "config/", "app/libexec/"))}
    need(controls == expected_controls, "fnOS review controls differ from the staged source")
    for name, pin, mode in (("app/bin/happy", product, 0o755),
                            ("ICON.PNG", proposal["small"], 0o644),
                            ("ICON_256.PNG", proposal["large"], 0o644)):
        member = members.get(name)
        need(member is not None and member["sha256"] == pin and member["mode"] == mode
             and member["bytes"] > 0, "fnOS review member differs from verified input")
    return {"status": "review_required", "lockSHA256": hashlib.sha256(raw).hexdigest(),
            "lockBase64": base64.b64encode(raw).decode("ascii")}


def approvals(raw, tag, source, *, signed=False):
    if not raw:
        return {}
    doc = native["parse_closed_json"](raw)
    need(type(doc) is dict and {"source", "version", "dsmBuild"} <= doc.keys()
         <= {"source", "version", "dsmBuild", "dsm", "dsmReadback", "qnap", "vendor", "fnos"}
         and doc["source"] == source["sourceCommit"] and doc["version"] == tag
         and type(doc["dsmBuild"]) is int and 1 <= doc["dsmBuild"] < 2**31,
         "HAPPY_NAS_APPROVALS must match this commit, version and DSM build")
    need("dsmReadback" not in doc or doc["dsmReadback"] == DSM_READBACK, "unknown DSM readback profile")
    for name, keys in (("dsm", DSM), ("qnap", QNAP.values()), ("fnos", ("archive", "small", "large"))):
        if name not in doc:
            continue
        values = doc[name]
        expected = set(keys)
        if name == "fnos":
            # A signed package needs no unsigned authorization; an unsigned
            # one needs it stated, never implied.
            if not signed:
                expected.add("allowUnsigned")
            if type(values) is dict and "fnpackURL" in values:
                expected.add("fnpackURL")
        if name == "qnap":
            expected.add("lifecycleReviewed")
        need(type(values) is dict and set(values) == expected and
             all(isinstance(values[k], str) and re.fullmatch("[0-9a-f]{64}", values[k]) for k in keys),
             "incomplete or malformed independent NAS approvals: " + name)
    if "qnap" in doc:
        need(doc["qnap"]["lifecycleReviewed"] is True, "QTS lifecycle has not been reviewed")
    if "fnos" in doc:
        # The roster above already refuses allowUnsigned on a signed package.
        need(signed or doc["fnos"]["allowUnsigned"] is True, "unsigned fnOS FPK not authorized")
        url = doc["fnos"].get("fnpackURL", FNPACK_URL)
        need(isinstance(url, str) and re.fullmatch(
            r"https://(?:(?:[a-z0-9-]+\.)*fnnas\.com|github\.com)/[a-zA-Z0-9._/-]+", url),
            "fnpack must use a public HTTPS vendor or GitHub artifact URL")
    need("qnap" not in doc or "vendor" in doc, "missing QNAP service source")
    if "vendor" in doc:
        vendor = doc["vendor"]
        need(type(vendor) is dict and set(vendor) == {"repo", "commit", "minimumQTS"}
             and all(isinstance(v, str) for v in vendor.values())
             and re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_-][A-Za-z0-9_.-]*", vendor["repo"])
             and re.fullmatch("[0-9a-f]{40}", vendor["commit"])
             and re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3}){2}", vendor["minimumQTS"]),
             "expected immutable QNAP vendor repository, commit and minimumQTS")
    return doc


def download(url, target, limit, digest=None):
    subprocess.run(["/usr/bin/curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
                    "--max-redirs", "4", "--max-time", "120", "--max-filesize", str(limit),
                    "--output", target, "--", url], check=True, env={"PATH": "/usr/bin:/bin"})
    need(0 < target.stat().st_size <= limit and (digest is None or sha(target) == digest),
         "unexpected vendor input or tool SHA-256")


def produce(script, *args):
    subprocess.run([sys.executable, "-IB", NATIVE/script, *args], cwd=ROOT, check=True)


def reviews(root, targets, approved):
    result, mismatches = {}, []
    for target in targets:
        file = root/target/"review.json"
        pin = sha(file)
        if approved is not None and approved.get(target) != pin:
            # Print every mismatch before failing, so a single attempt yields
            # all digests the operator needs before rerunning the failed job.
            mismatches.append(target)
            print(f"::error::independent review differs: {target}: got {pin}, "
                  f"approved {approved.get(target)}")
        result[target] = {"sha256": pin, "proposal": read(file)}
    need(not mismatches, "independent review differs: " + ", ".join(mismatches))
    return result


def check(root, platform, names, source, binaries):
    sidecar = "fnos.json" if platform == "fnos" else platform+"-pair.json"
    receipt = read(root/sidecar)
    need(receipt["source"] == source["sourceCommit"] and receipt["tree"] == source["sourceTree"]
         and receipt["binaries"] == binaries and len(receipt["artifacts"]) == len(names),
         "NAS receipt source, binaries or count differ")
    files = {sidecar: sha(root/sidecar)}
    if platform == "fnos":
        files["Happy.lock.json"] = sha(root/"Happy.lock.json")
        need(receipt["signed"] is (fnos_key is not None) and receipt["lockSHA256"] == files["Happy.lock.json"]
             and receipt["fnpackSHA256"] == FNPACK, "unexpected fnOS lock or producer")
    for row in receipt["artifacts"]:
        name = names[row["architecture"]]
        need(row["platform"] == platform and name not in files and row["path"] == str(root/name)
             and sha(root/name) == row["sha256"], "NAS artifact changed")
        files[name] = row["sha256"]
    need(set(os.listdir(root)) == set(files), "unexpected NAS producer output")
    return files


def assemble(tag, work, source, pins, config, icons, output, publish, fnos_key=None):
    version, serial = tag[1:], config.get("dsmBuild", 1)
    blocked, proposals, artifacts = {}, {}, {}
    partial = "qnap" not in config
    report = dict(format="happy-nas-release-v1", version=tag, source=source["sourceCommit"],
                  tree=source["sourceTree"], dsmBuild=serial, binaries=pins, signed=False,
                  qnapFreshOnly=True, nasPartial=partial, reviews=proposals, artifacts=artifacts, blocked=blocked)

    def collect(platform, names, products):
        root = work/platform
        for name, pin in check(root, platform, names, source, products).items():
            path = output/name
            with (root/name).open("rb") as src, path.open("xb") as dst:
                os.fchmod(dst.fileno(), 0o600)
                shutil.copyfileobj(src, dst)
            need(sha(path) == pin, "NAS file changed during collection")
            artifacts[name] = pin

    if config.get("dsmReadback") == DSM_READBACK:
        report["dsmReadback"] = DSM_READBACK

    def build_dsm():
        # Preparation produces proposals only. Never feed their observed digests
        # back to a build command in place of separately supplied review pins.
        dsm = work/"dsm-review"
        dsm_version = f"{version}-{serial}"
        flags = []
        if config.get("dsmReadback") == DSM_READBACK:
            flags.append("--stage-readback")
        produce("synology/prepare-pair.py", *flags, "--native-version", tag, "--version", dsm_version,
                "--icons", icons, "--amd64", DSM["amd64"], "7.0-40314", pins["amd64"],
                "--arm64", DSM["arm64"], "7.0-40314", pins["arm64"], "--output", dsm)
        proposal = reviews(dsm, DSM, config.get("dsm"))
        if "dsm" in config:
            produce("synology/build-pair.py", *flags, "--native-version", tag, "--icons", icons,
                    "--amd64", dsm/"amd64/review.json", config["dsm"]["amd64"],
                    "--arm64", dsm/"arm64/review.json", config["dsm"]["arm64"], "--output", work/"dsm")
            return proposal, {a: f"Happy-{dsm_version}-{t}.spk" for a, t in DSM.items()}, ""
        return proposal, {}, "Both DSM review digests are required"

    def build_qnap():
        if "vendor" in config:
            vendor = config["vendor"]
            directory, staged = work/"vendor", work/"qnap-review"
            directory.mkdir(mode=0o700)
            base = f"https://raw.githubusercontent.com/{vendor['repo']}/{vendor['commit']}/"
            for name in ("Happy.sh", "package_routines", "THIRD_PARTY_NOTICES.md"):
                download(base+name, directory/name, QDK["LIMITS"][name])
                # The QDK project builder reads these as private inputs.
                os.chmod(directory/name, 0o600)
            produce("qnap/prepare-native-pair.py", "--native-version", tag, "--version", version,
                    "--minimum-qts", vendor["minimumQTS"], "--vendor-dir", directory, "--include-runtime-notices",
                    "--with-local-actor",
                    "--x86_64-sha256", pins["amd64"], "--arm_64-sha256", pins["arm64"], "--output", staged)
            proposal = reviews(staged, QNAP.values(), config.get("qnap"))
            if "qnap" in config:
                tool = work/"qdk.deb"
                download(QDK_URL, tool, 4 << 20, QDK["QDK_ASSET_SHA256"])
                produce("qnap/build-pair.py", "--native-version", tag, "--review-dir", staged,
                        "--x86_64-review-sha256", config["qnap"]["x86_64"],
                        "--arm_64-review-sha256", config["qnap"]["arm_64"], "--qdk-deb", tool,
                        "--output", work/"qnap")
                return proposal, {a: f"Happy_{version}_{t}.qpkg" for a, t in QNAP.items()}, ""
            return proposal, {}, "Both QDK project review digests are required"
        return None, {}, "Missing reviewed QTS service, install routines and vendor notices"

    def build_fnos():
        bundle = ROOT/"bin/packages"/native["archive_names"](tag)[1][0]
        proposal = dict(archive=sha(bundle), small=sha(icons/"ICON.PNG"),
                        large=sha(icons/"ICON_256.PNG"))
        if "fnos" in config:
            approved = config["fnos"]
            for key, value in proposal.items():
                if approved[key] != value:
                    print(f"::error::fnOS reviewed input differs: {key}: got {value}, "
                          f"approved {approved[key]}")
            need(all(approved[k] == v for k, v in proposal.items()), "fnOS reviewed inputs differ")
            tool = work/"fnpack"
            download(approved.get("fnpackURL", FNPACK_URL), tool, 16 << 20, FNPACK)
            tool.chmod(0o700)
            # With a key the package is signed with the approved developer
            # certificate and named accordingly; without one it stays the
            # authorized unsigned artifact.
            signing = ["--key", str(fnos_key)] if fnos_key is not None else []
            produce("fnos/build-fpk.py", "--native-version", tag, "--revision", source["sourceCommit"],
                    "--sha256", approved["archive"], "--version", version, "--icons", icons,
                    "--icon-sha256", approved["small"], "--large-icon-sha256", approved["large"],
                    "--fnpack", tool, "--output", work/"fnos", *signing)
            suffix = "" if fnos_key is not None else "-unsigned"
            return proposal, {"amd64": f"Happy-{version}-x86{suffix}.fpk"}, ""
        if not publish:
            # Rehearse the exact unsigned project without invoking fnpack or
            # converting observed preview inputs into release approval.
            produce("fnos/build-fpk.py", "--stage-only", "--native-version", tag,
                    "--revision", source["sourceCommit"], "--sha256", proposal["archive"],
                    "--version", version, "--icons", icons, "--icon-sha256", proposal["small"],
                    "--large-icon-sha256", proposal["large"], "--output", work/"fnos-review")
        return proposal, {}, "Missing approved native archive, icons or pinned fnpack URL"

    # All three producers read the same verified Linux build and immutable
    # icons. Each writes only its own private paths. Keep publication of NAS
    # artifacts single-threaded and wait for all builds before collection.
    builders = {"dsm": build_dsm, "qnap": build_qnap, "fnos": build_fnos}
    with ThreadPoolExecutor(max_workers=len(builders)) as pool:
        pending = {platform: pool.submit(build) for platform, build in builders.items()}
        results = {platform: job.result() for platform, job in pending.items()}
    for platform, (proposal, names, reason) in results.items():
        if proposal is not None:
            proposals[platform] = proposal
        if reason:
            blocked[platform] = reason
        else:
            products = {"amd64": pins["amd64"]} if platform == "fnos" else pins
            collect(platform, names, products)
    if not publish and "fnos" not in config:
        report["fnosReviewProject"] = fnos_review_project(
            work/"fnos-review/Happy.lock.json", source, version, proposals["fnos"], pins["amd64"])
    report["state"] = "blocked" if blocked else ("ready" if publish else "preview")
    return report


def gate(report, publish):
    unexpected = [name for name in report["blocked"] if name != "qnap" or not report.get("nasPartial")]
    need(not publish or not unexpected, "incomplete NAS release; see nas-status.json")


def main(args):
    tag, output = args.version, args.output
    need(re.fullmatch(r"v(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}", tag)
         and tag != "v0.0.0" and len(tag) <= 11, "expected vX.Y.Z within QDK's 10-character numeric version limit")
    need(output.is_absolute() and output.parent.resolve(strict=True) == output.parent
         and output.name not in ("", ".", "..") and not output.is_relative_to(ROOT)
         and not os.path.lexists(output), "use a fresh canonical directory outside checkout")
    source = native["source_identity"]()
    key = None if args.fnos_key is None else args.fnos_key.resolve(strict=True)
    need(key is None or (key.is_absolute() and not key.is_relative_to(output.parent)), "use a developer key outside the output area")
    config = approvals(os.environ.get("HAPPY_NAS_APPROVALS"), tag, source, signed=key is not None)
    pins, web = {}, set()
    for arch in DSM:
        product = native["verified_program"](ROOT, tag, arch, "product", source)
        pins[arch] = product["sha256"]
        web.add(native["product_web_pin"](ROOT, tag, arch, product))
    need(len(web) == 1 and None not in web, "expected one verified frontend across both Linux products")
    output.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="happy-release-") as tmp:
        work = Path(tmp)
        icons = work/"icons"
        subprocess.run(["/usr/bin/python3", "-IB", ROOT/"scripts/prepare-nas-icons.py", icons], check=True)
        report = assemble(tag, work, source, pins, config, icons, output, args.publish, fnos_key=key)
        if not args.publish:
            report["reviewPNGs"] = review_pngs(icons)
    need(native["source_identity"]() == source and set(os.listdir(output)) == set(report["artifacts"]),
         "unexpected source or NAS output change")
    with (output/"nas-status.json").open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=2, sort_keys=True)
        file.write("\n")
    for platform, reason in report["blocked"].items():
        level = "error" if args.publish else "warning"
        print(f"::{level}::{platform}: {reason}")
    gate(report, args.publish)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--version", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--publish", action="store_true")
    parser.add_argument("--fnos-key", type=Path, help="developer private key; signs the fnOS package with the approved certificate")
    try:
        main(parser.parse_args())
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"NAS release refused: {exc}\n")
