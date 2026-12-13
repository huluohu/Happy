"""Build four local distributions concurrently and join six platforms for review.

Run on Linux after package.sh --linux-only VERSION and independent DSM/QNAP
pair preparation, fnOS staging and OpenWrt signing. Use one exclusive clean
checkout with installed tools. No signing, registry push, load or deployment.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tarfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
JOIN = runpy.run_path(str(ROOT/"scripts/join-platform-cohort.py"))


def review(path, pin):
    # Early identity comparison only. Each builder reopens the approved input
    # with its original custody, full schema and payload checks.
    check = JOIN["check"]
    need = check["need"]
    info = path.lstat()
    need(path.is_absolute() and path.resolve(strict=True) == path and stat.S_ISREG(info.st_mode)
         and 0 < info.st_size <= 4 << 20 and check["H"].fullmatch(pin), "invalid review or pin")
    with path.open("rb") as stream:
        raw = stream.read((4 << 20)+1)
    need(len(raw) == info.st_size and sha256(raw).hexdigest() == pin, "review digest differs")
    return check["obj"](raw)


def commands(a):
    check = JOIN["check"]
    need = check["need"]
    out = a.output
    need(sys.platform == "linux" and out.is_absolute() and not out.is_relative_to(ROOT)
         and out.parent.resolve(strict=True) == out.parent and not out.parent.stat().st_mode & 0o022
         and not os.path.lexists(out), "choose a new directory outside checkout under a private parent")
    rows, cohort, source = JOIN["linux_build"](a.version, a.revision, out)
    hashes = cohort["binaries"]
    trust = check["openwrt_trust"](a)
    need(trust is not None and not out.is_relative_to(a.openwrt.parent), "separate signed APK pair required")
    apks, version, _ = check["received_openwrt"](a.openwrt, trust, cohort)
    for item in apks:
        proof = check["artifact"](item, a.revision, cohort["tree"], hashes[item["architecture"]], a.apk_root)
        need(proof["apkVersion"] == version, "signed APK version differs from receipt")

    dsm = ["--reviewed-stages",a.dsm_stages,"--output",out/"dsm"]
    qnap = ["--native-version",a.version,"--review-dir",a.qnap_reviews,
            "--qdk-deb",a.qdk_deb,"--output",out/"qnap"]
    for arch, target in (("amd64","x86_64"),("arm64","arm_64")):
        dp = getattr(a, "dsm_"+arch+"_sha256")
        qp = getattr(a, "qnap_"+arch+"_sha256")
        path = a.dsm_stages/arch/"review.json"
        syn = review(path,dp)
        nas = review(a.qnap_reviews/target/"review.json",qp)
        need(all(r["revision"] == a.revision and r["tree"] == cohort["tree"] for r in (syn,nas))
             and syn["elfArch"] == arch and nas["qdkArch"] == target
             and syn["binarySHA256"] == hashes[arch] == nas["files"]["happy"],
             "NAS reviews do not match both Linux products")
        dsm += ["--"+arch,path,dp]
        qnap += ["--"+target+"-review-sha256",qp]

    lock = review(a.fnos_stage/"Happy.lock.json",a.fnos_lock_sha256)
    fv = lock["version"]
    need(isinstance(fv,str) and fv and "/" not in fv and lock["sourceCommit"] == a.revision
         and lock["sourceTree"] == cohort["tree"] and lock["members"]["app/bin/happy"]["sha256"] == hashes["amd64"]
         and lock["archiveSHA256"] == next(row["sha256"] for row in rows if row["architecture"] == "amd64"),
         "fnOS review differs from the checked Linux archive")
    packages = ROOT/"bin/packages"
    docker = packages/("happy-docker-"+a.version)
    fnos = packages/f"happy-fnos-{a.version}-{fv}"
    need(not os.path.lexists(docker) and not os.path.lexists(fnos), "existing Docker or fnOS output; use manual join")
    need(not any(out.is_relative_to(parent) for parent in (a.fnos_stage,a.dsm_stages,a.qnap_reviews)),
         "output must be separate from reviewed inputs")
    need(JOIN["native"]["source_identity"](ROOT) == source, "source changed during input checks")
    jobs = {
        "docker": ("scripts/build-docker-native.py",
                   ["--version",a.version,"--revision",a.revision,"--repository",a.repository]),
        "dsm": ("packaging/native/synology/build-pair.py",dsm),
        "qnap": ("packaging/native/qnap/build-pair.py",qnap),
        "fnos": ("packaging/native/fnos/build-fpk.py",
                 ["--native-version",a.version,"--reviewed-stage",a.fnos_stage,
                  "--lock-sha256",a.fnos_lock_sha256,"--fnpack",a.fnpack]),
    }
    args = ["--version",a.version,"--from-linux-build",a.revision,
            "--docker",docker/"docker-pair.json","--fnos",fnos/"fnos.json",
            "--dsm-pair",out/"dsm/dsm-pair.json","--qnap-pair",out/"qnap/qnap-pair.json",
            "--openwrt",a.openwrt,"--apk-root",a.apk_root,"--openwrt-pair-sha256",trust[0],
            "--openwrt-key",trust[1],"--openwrt-key-sha256",trust[2],"--output",out/"candidate.json"]
    return jobs, list(map(str,args))


def invoke(cmd):
    subprocess.run(cmd, cwd=ROOT, check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)


def assemble(a):
    jobs, args = commands(a)
    a.output.mkdir(mode=0o700)
    failed = []
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        work = {name:pool.submit(invoke,[sys.executable,"-I","-B",str(ROOT/path),*map(str,flags)])
                for name,(path,flags) in jobs.items()}
        for name, task in work.items():
            try:
                task.result()
            except (OSError, subprocess.CalledProcessError):
                failed.append(name)
                print(name+": failed", file=sys.stderr)
            else:
                print(name+": local builder returned; pending cohort verification", file=sys.stderr)
    if failed:
        raise ValueError("failed: "+", ".join(failed)+"; retain other outputs for manual join after review")
    JOIN["main"](args)


class Once(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace,self.dest,None) is not None:
            parser.error(option_string+" supplied twice")
        setattr(namespace,self.dest,value)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__,allow_abbrev=False,epilog=(
        "DSM: prepare-pair output; QNAP: prepare-native-pair flat reviews; fnOS: stage-project output. "
        "Supply independent review.json/Happy.lock.json hashes. Docker and fnOS retain their normal new "
        "bin/packages directories. DSM, QNAP and candidate.json use --output. On failure retain completed "
        "work, run missing builders separately and use join-platform-cohort.py with the same OpenWrt pins."))
    for name in ("version","revision","repository","dsm-amd64-sha256","dsm-arm64-sha256",
                 "qnap-amd64-sha256","qnap-arm64-sha256","fnos-lock-sha256"):
        p.add_argument("--"+name,action=Once,required=True)
    for name in ("dsm-stages","qnap-reviews","fnos-stage","fnpack","qdk-deb","openwrt","apk-root","output"):
        p.add_argument("--"+name,action=Once,type=Path,required=True)
    JOIN["check"]["openwrt_options"](p)
    try:
        assemble(p.parse_args(argv))
    except (OSError, ValueError, TypeError, AttributeError, KeyError, IndexError, EOFError,
            RecursionError, tarfile.TarError, zlib.error, subprocess.SubprocessError) as exc:
        p.exit(1, f"Parallel assembly refused: {exc}\n")


if __name__ == "__main__":
    main()
