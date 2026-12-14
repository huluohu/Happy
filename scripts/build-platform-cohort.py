"""Build four local distributions concurrently and join six platforms for review.

Run on Linux after package.sh --linux-only VERSION and independent DSM/QNAP
pair preparation, fnOS staging and OpenWrt signing. Use one exclusive clean
checkout with installed tools. No signing, registry push, load or deployment.
"""
import argparse
from contextlib import ExitStack, redirect_stdout
import io
import json
import tempfile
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


def qnap_reviews(a, cohort):
    # Both flat inputs and archived projects use the pair builder's closed
    # approval format. Check this before spending the other build slots.
    need = JOIN["need"]
    qdk = runpy.run_path(str(Path(__file__).resolve().parents[1]/"packaging/native/qnap/prepare-qdk-project.py"))
    common, reviews = None, {}
    for arch, target in (("amd64","x86_64"),("arm64","arm_64")):
        path = a.qnap_reviews/target/"review.json"
        need(path.is_absolute() and path.resolve(strict=True) == path, "invalid QNAP review path")
        record = qdk["review"](path, getattr(a,"qnap_"+arch+"_sha256"))
        need((record["revision"],record["tree"],record["qdkArch"],record["files"]["happy"]) ==
             (a.revision,cohort["tree"],target,cohort["binaries"][arch]), "wrong QNAP project source")
        shared = {k:v for k,v in record["files"].items() if k not in ("happy",qdk["ACTOR_HELPER"])}
        profile = (record["version"],record["minimumQTS"],record["format"],shared)
        need(common is None or common == profile, "mixed QNAP release")
        common = profile
        reviews[arch] = record
    return reviews


def reviewed_qnap(a, cohort, evidence):
    need = JOIN["need"]
    results = [item for item in evidence if item["platform"] == "qnap"]
    need(sorted(item["architecture"] for item in results) == ["amd64","arm64"], "missing QNAP pair")
    # Two internally consistent files can be from another approved
    # profile of the same commit. Compare with the original approvals.
    reviews = qnap_reviews(a, cohort)
    for item in results:
        record = reviews[item["architecture"]]
        files = record["files"]
        need(item["qpkgVersion"] == record["version"] and item["minimumQTS"] == record["minimumQTS"]
             and item["routinesSHA256"] == files["package_routines"]
             and item["serviceSHA256"] == files["Happy.sh"]
             and item["noticesSHA256"] == files["THIRD_PARTY_NOTICES.md"]
             and item.get("actorHookSHA256") == files.get("Happy-local-actor.sh")
             and item.get("actorHelperSHA256") == files.get("happy-qnap-owned-start"),
             "retained QNAP output differs from reviewed configuration")


def archived_qnap(a, reviews):
    # Validate both retained original projects before dispatching any build.
    # The pair builder repeats the checks against its own actual work copies.
    need = JOIN["need"]
    folder = a.qnap_prepared_projects
    need(folder.is_absolute() and folder.resolve(strict=True) == folder
         and not a.output.is_relative_to(folder), "separate canonical archived QNAP projects required")
    pair = runpy.run_path(str(Path(__file__).resolve().parents[1]/"packaging/native/qnap/build-pair.py"))
    flags = ["--prepared-projects",folder]
    for target, arch in pair["prepare"]["TARGETS"].items():
        pin = getattr(a, "qnap_"+arch+"_project_sha256")
        review = reviews[arch]
        with tempfile.TemporaryDirectory(dir=a.output.parent, prefix=".qnap-check-") as tmp:
            pair["builder"].stage_project(None,folder/target,review,Path(tmp),project_pin=pin)
        flags.extend(["--"+target+"-project-sha256", pin])
    return flags


def commands(a):
    with ExitStack() as held:
        return _commands(a, held)


def _commands(a, held):
    check = JOIN["check"]
    need = check["need"]
    out = a.output
    need(sys.platform == "linux" and out.is_absolute() and not out.is_relative_to(ROOT)
         and out.parent.resolve(strict=True) == out.parent and not out.parent.stat().st_mode & 0o022
         and (a.resume_sha256 or not os.path.lexists(out)), "choose a new directory outside checkout under a private parent")
    rows, cohort, source = JOIN["linux_build"](a.version, a.revision, out)
    hashes = cohort["binaries"]
    trust = check["openwrt_trust"](a, held)
    need(trust is not None and not out.is_relative_to(a.openwrt.parent), "separate signed APK pair required")
    reports = check["docker_source_trust"](a)
    if reports is not None:
        need(not out.is_relative_to(reports[0]), "write outside Docker source reports")
        check["source_appendix"](reports, cohort)
    apks, version, stamps = check["received_openwrt"](a.openwrt, trust, cohort)
    for item in apks:
        proof = check["artifact"](item, a.revision, cohort["tree"], hashes[item["architecture"]], a.apk_root)
        need(proof["apkVersion"] == version, "signed APK version differs from receipt")

    if check["has_indexes"](trust):
        need(not out.is_relative_to(trust[3]["repositories"]), "write outside the APK repositories")
        check["verify_indexes"](a.openwrt, trust, cohort, version, stamps)
    elif len(trust) == 4:
        check["verify_ipks"](a.openwrt, trust, cohort, version, stamps)
    jobs, paths = local_jobs(a, (source, rows, cohort), ("docker","dsm","qnap","fnos"),
                              allow_existing=bool(a.resume_sha256))
    args = ["--version",a.version,"--from-linux-build",a.revision,
            "--docker",paths["docker"],"--fnos",paths["fnos"],
            "--dsm-pair",paths["dsm"],"--qnap-pair",paths["qnap"],
            "--openwrt",a.openwrt,"--apk-root",a.apk_root,"--openwrt-pair-sha256",trust[0],
            "--openwrt-key",trust[1],"--openwrt-key-sha256",trust[2],"--output",out/"candidate.json"]
    if reports is not None:
        args.extend(["--docker-source-reports",reports[0],"--docker-source-revision",reports[1],
                     "--docker-source-amd64-sha256",reports[2],"--docker-source-arm64-sha256",reports[3]])
    if len(trust) == 4:
        prefix = "--openwrt-index-" if check["has_indexes"](trust) else "--openwrt-ipk-"
        for key, value in trust[3].items():
            args.extend([prefix+key, value])
    if a.record_on_failure or a.resume_sha256:
        if a.resume_sha256:
            directory_id(out)
            need(stat.S_IMODE(out.stat().st_mode) == 0o700 and not os.path.lexists(out/"candidate.json"),
                 "require an unchanged private interruption directory without a draft")
        for row in rows:
            check["artifact"](row,a.revision,cohort["tree"],hashes[row["architecture"]],None)
    return jobs, list(map(str,args)), paths, (source, rows, cohort)


def local_jobs(a, proof, roles, *, allow_existing=False):
    source, rows, cohort = proof
    need = JOIN["need"]
    out, hashes, packages = a.output, cohort["binaries"], ROOT/"bin/packages"
    jobs, paths = {}, {}
    if "dsm" in roles:
        need(not out.is_relative_to(a.dsm_stages), "output must be separate from reviewed inputs")
        dsm = ["--reviewed-stages",a.dsm_stages,"--output",out/"dsm"]
        for arch in ("amd64","arm64"):
            pin = getattr(a,"dsm_"+arch+"_sha256")
            path = a.dsm_stages/arch/"review.json"
            syn = review(path,pin)
            need(syn["revision"] == a.revision and syn["tree"] == cohort["tree"]
                 and syn["elfArch"] == arch and syn["binarySHA256"] == hashes[arch],
                 "DSM reviews do not match both Linux products")
            dsm += ["--"+arch,path,pin]
        jobs["dsm"] = "packaging/native/synology/build-pair.py", dsm
        paths["dsm"] = out/"dsm/dsm-pair.json"
    if "qnap" in roles:
        need(not out.is_relative_to(a.qnap_reviews), "output must be separate from reviewed inputs")
        reviews = qnap_reviews(a,cohort)
        qnap = ["--native-version",a.version,"--review-dir",a.qnap_reviews,
                "--qdk-deb",a.qdk_deb,"--output",out/"qnap"]
        for arch,target in (("amd64","x86_64"),("arm64","arm_64")):
            qnap += ["--"+target+"-review-sha256",getattr(a,"qnap_"+arch+"_sha256")]
        if hasattr(a,"qnap_prepared_projects"):
            qnap += archived_qnap(a,reviews)
        jobs["qnap"] = "packaging/native/qnap/build-pair.py", qnap
        paths["qnap"] = out/"qnap/qnap-pair.json"
    if "docker" in roles:
        flags = ["--version",a.version,"--revision",a.revision,"--repository",a.repository]
        if hasattr(a,"frp_archives"):
            flags += ["--frp-archives",a.frp_archives]
        jobs["docker"] = "scripts/build-docker-native.py", flags
        paths["docker"] = packages/("happy-docker-"+a.version)/"docker-pair.json"
    if "fnos" in roles:
        need(not out.is_relative_to(a.fnos_stage), "output must be separate from reviewed inputs")
        lock = review(a.fnos_stage/"Happy.lock.json",a.fnos_lock_sha256)
        fv = lock["version"]
        need(isinstance(fv,str) and fv and "/" not in fv and lock["sourceCommit"] == a.revision
             and lock["sourceTree"] == cohort["tree"] and lock["members"]["app/bin/happy"]["sha256"] == hashes["amd64"]
             and lock["archiveSHA256"] == next(row["sha256"] for row in rows if row["architecture"] == "amd64"),
             "fnOS review differs from the checked Linux archive")
        jobs["fnos"] = ("packaging/native/fnos/build-fpk.py",
                        ["--native-version",a.version,"--reviewed-stage",a.fnos_stage,
                         "--lock-sha256",a.fnos_lock_sha256,"--fnpack",a.fnpack])
        paths["fnos"] = packages/f"happy-fnos-{a.version}-{fv}"/"fnos.json"
    if not allow_existing:
        need(all(not os.path.lexists(p.parent) for p in paths.values()),
             "existing selected output; use manual join")
    need(JOIN["native"]["source_identity"](ROOT) == source, "source changed during input checks")
    return jobs,paths


def directory_id(path):
    meta = path.lstat()
    JOIN["need"](stat.S_ISDIR(meta.st_mode) and path.resolve(strict=True) == path
                 and meta.st_uid == os.geteuid() and not meta.st_mode & 0o022, "untrusted local root")
    return [meta.st_dev,meta.st_ino]


def binding(a, source, rows, cohort):
    # Hash only the public build selection and approval inputs. No environment,
    # key material or script output is used to choose a branch.
    options = {k:v for k,v in vars(a).items() if k not in ("record_on_failure","resume_sha256")}
    if "frp_archives" in options:
        # In addition to the selected absolute path, bind the two independently
        # pinned release inputs, never checksums supplied by that directory.
        release = runpy.run_path(str(Path(__file__).with_name("frp-native-supplement.py")))
        options["frpArchiveSHA256"] = {arch:release["PINS"][arch][0] for arch in ("amd64","arm64")}
    roots = [directory_id(p) for p in (ROOT/"bin/packages",a.output)]
    data = json.dumps([options,source,rows,cohort,roots,os.geteuid(),os.getegid()],
                      default=str,sort_keys=True).encode()
    return sha256(data).hexdigest()


def retained(a, paths, proof, roles):
    source, linux, cohort = proof
    check = JOIN["check"]
    need = check["need"]
    records = {}
    for name in sorted(roles):
        path = paths[name]
        root = path.parent
        identity = directory_id(root)
        need(stat.S_ISREG(path.lstat().st_mode), "missing local receipt")
        raw = JOIN["read"](path)
        receipt = check["obj"](raw)
        pin = sha256(raw).hexdigest()
        archs = ("amd64",) if name == "fnos" else ("amd64","arm64")
        items = receipt["artifacts"]
        need(receipt["source"] == cohort["source"] and receipt["tree"] == cohort["tree"]
             and receipt["binaries"] == {k:cohort["binaries"][k] for k in archs}
             and sorted(row["architecture"] for row in items) == list(archs),
             "saved branch differs from native cohort")
        expected = {path}
        if name == "fnos":
            expected.add(root/"Happy.lock.json")
            need(receipt["lockSHA256"] == a.fnos_lock_sha256, "different fnOS approval")
        for row in items:
            member = Path(row["path"])
            need(row["platform"] == name and member.parent == root and member not in expected
                 and str(member) == row["path"], "wrong local artifact role")
            expected.add(member)
        need(set(root.iterdir()) == expected, "unexpected retained files")
        for member in expected:
            info = member.lstat()
            need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
                 and not info.st_mode & 0o022, "invalid retained file")
        results = [check["artifact"](row, a.revision, cohort["tree"],
                                     cohort["binaries"][row["architecture"]], None) for row in items]
        if name == "docker":
            verify = runpy.run_path(str(Path(__file__).with_name("build-docker-native.py")))["verify_pair_member"]
            for row in items:
                verify(row,"https://github.com/"+a.repository,source["sourceDateEpoch"])
        elif name == "qnap":
            need(all(row["qdkFormat"] == "native-fresh-pair-v1" for row in items), "wrong QDK format")
            check["qdk_pair"](results)
            reviewed_qnap(a, cohort, results)
        elif name == "dsm":
            need(len({r["dsmVersion"] for r in results}) == 1, "mixed DSM versions")
        else:
            check["verify_fnos_receipt"](dict(cohort, artifacts=linux+items),pin)
        need(identity == directory_id(root) and JOIN["read"](path) == raw, "branch changed")
        records[name] = dict(root=identity, receiptSHA256=pin,
                             artifacts={row["architecture"]:row["sha256"] for row in items})
    return records


def progress(a, paths, proof, roles):
    return {"format":"happy-local-interruption-v1","revision":a.revision,"version":a.version,
            "repository":a.repository, "source":proof[0], "binaries":proof[2]["binaries"],
            "approvals":{k:v for k,v in vars(a).items() if k.endswith("_sha256") and k != "resume_sha256"},
            "binding":binding(a,*proof), "completed":retained(a,paths,proof,roles)}


def save(a, doc):
    with tempfile.TemporaryDirectory(dir=a.output) as temp:
        path = Path(temp)/"partial"
        path.write_text(json.dumps(doc,indent=2,sort_keys=True)+"\n",encoding="ascii")
        path.chmod(0o600)
        os.link(path,a.output/"partial.json",follow_symlinks=False)


def resume(a, paths, proof):
    need = JOIN["need"]
    doc = review(a.output/"partial.json", a.resume_sha256)
    done = doc["completed"]
    need(type(done) is dict and set() < set(done) < set(paths)
         and doc["binding"] == binding(a,*proof), "different build, root or approvals")
    for name,path in paths.items():
        need(os.path.lexists(path.parent) == (name in done), "retained or missing output conflict")
    need(set(os.listdir(a.output)) == {"partial.json"} | (set(done) & {"qnap","dsm"}),
         "unexpected interrupted assembly contents")
    need(doc == progress(a,paths,proof,done), "interrupted output changed")
    return doc


def branch_stamps(paths):
    # Observe all four producer directories before the private join, including
    # the branches just rebuilt. Content checks are separate from these stamps.
    result = {}
    for receipt in paths.values():
        root = receipt.parent
        directory_id(root)
        members = list(root.iterdir())
        JOIN["need"](len(members) == 3 and receipt in members, "unexpected local producer layout")
        for path in (root,*members):
            s = path.lstat()
            JOIN["need"](path == root or (stat.S_ISREG(s.st_mode) and s.st_nlink == 1
                         and s.st_uid == os.geteuid()), "unexpected local producer member")
            result[path] = (s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    return result


def check_draft(a, paths, initial, draft, proof, held):
    check = JOIN["check"]
    need = check["need"]
    _, linux, cohort = proof
    need(all(draft[k] == cohort[k] for k in ("source","tree","binaries"))
         and [r for r in draft["artifacts"] if r["platform"] == "linux"] == linux,
         "draft differs from the original Linux build")
    need(branch_stamps(paths) == initial, "producer changed during join")
    for role, receipt in paths.items():
        doc = check["obj"](JOIN["read"](receipt))
        rows = [r for r in draft["artifacts"] if r["platform"] == role]
        need(len(rows) == (1 if role == "fnos" else 2)
             and sorted(doc["artifacts"],key=lambda r:r["architecture"]) == rows
             and doc["source"] == cohort["source"] and doc["tree"] == cohort["tree"]
             and doc["binaries"] == {r["architecture"]:cohort["binaries"][r["architecture"]] for r in rows},
             "local receipt differs from draft")
        files = {receipt}
        if role == "fnos":
            lock = receipt.with_name("Happy.lock.json")
            need(check["sha"](lock) == doc["lockSHA256"] == a.fnos_lock_sha256, "changed fnOS lock")
            files.add(lock)
        for row in rows:
            member = Path(row["path"])
            need(member.parent == receipt.parent and member not in files and member in initial
                 and check["sha"](member) == row["sha256"], "local artifact differs from draft")
            files.add(member)
        need(set(receipt.parent.iterdir()) == files, "unexpected local artifacts")
    trust = check["openwrt_trust"](a, held)
    if check["has_archives"](trust):
        stamps = check["received_openwrt"](a.openwrt, trust, cohort)[2]
    evidence = check["verify_candidate"](draft,a.apk_root,openwrt=trust,
                                         source_trust=check["docker_source_trust"](a))
    reviewed_qnap(a, cohort, evidence)
    need(branch_stamps(paths) == initial, "producer changed during final verification")
    if check["has_archives"](trust):
        def recheck():
            need(check["received_openwrt"](a.openwrt, trust, cohort)[2] == stamps,
                 "OpenWrt archive or projected tools changed during resume")
        return recheck


def checked_join(a, args, paths, doc):
    # Original paths, not relocated handoff aliases. The normal join validates
    # all products first; do not expose a draft before the final recheck.
    with ExitStack() as held, tempfile.TemporaryDirectory(dir=a.output) as temp:
        candidate = Path(temp)/"draft"
        reports = JOIN["check"]["docker_source_trust"](a)
        if reports is not None:
            initial_reports = JOIN["check"]["source_snapshot"](reports)
        initial = branch_stamps(paths)
        redirected = args.copy()
        redirected[args.index("--output")+1] = str(candidate)
        with redirect_stdout(io.StringIO()):
            JOIN["main"](redirected)
        _, _, current, proof = commands(a)
        JOIN["need"](paths == current and review(a.output/"partial.json",a.resume_sha256) == doc
                     and progress(a,paths,proof,doc["completed"]) == doc, "saved evidence changed during assembly")
        raw = JOIN["read"](candidate)
        draft = JOIN["check"]["obj"](raw)
        for role, record in doc["completed"].items():
            JOIN["need"]({r["architecture"]:r["sha256"] for r in draft["artifacts"]
                          if r["platform"] == role} == record["artifacts"], "draft differs from retained evidence")
        check_archives = check_draft(a,paths,initial,draft,proof,held)
        JOIN["need"](JOIN["read"](candidate) == raw and binding(a,*proof) == doc["binding"]
                     and review(a.output/"partial.json",a.resume_sha256) == doc, "draft or binding changed")
        if reports is not None:
            JOIN["need"](JOIN["check"]["source_snapshot"](reports) == initial_reports,
                         "Docker source reports changed during resumed assembly")
        if check_archives:
            check_archives()
        os.link(candidate,a.output/"candidate.json",follow_symlinks=False)
    print("Candidate written for independent review only. No release or runtime approval.")


def invoke(cmd):
    subprocess.run(cmd, cwd=ROOT, check=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)


def check_build_inputs(a,jobs,paths):
    if "qnap" in jobs:
        # QDK runs in a private subtree of this exact output. An interruption
        # record pins its location, so a retry cannot repair an unsafe name.
        # Review files aren't vendor working paths; don't constrain those.
        qdk = runpy.run_path(str(Path(__file__).resolve().parents[1]/"packaging/native/qnap/prepare-qdk-project.py"))
        JOIN["need"](qdk["match"](qdk["PATH"], str(paths["qnap"].parent)),
                     "choose a QDK-safe --output (ASCII letters, digits, dot, underscore and hyphen in each component)")
    if hasattr(a, "frp_archives"):
        # Validate both before dispatch (also on resume). Docker rereads and
        # authenticates the pair independently before assembling its contexts.
        builder = runpy.run_path(str(Path(__file__).with_name("build-docker-native.py")))
        builder["reviewed_frp"](a.frp_archives)


def assemble(a):
    jobs, args, paths, proof = commands(a)
    if a.resume_sha256:
        doc = resume(a,paths,proof)
        jobs = {k:v for k,v in jobs.items() if k not in doc["completed"]}
    check_build_inputs(a,jobs,paths)
    if not a.resume_sha256:
        a.output.mkdir(mode=0o700)
    if a.record_on_failure:
        initial = binding(a,*proof)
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
        if a.record_on_failure and len(failed) < len(jobs):
            doc = progress(a,paths,proof,set(jobs)-set(failed))
            JOIN["need"](doc["binding"] == initial, "assembly roots changed")
            save(a,doc)
            raise ValueError("inspect partial.json independently before --resume-sha256; no candidate written")
        raise ValueError("failed: "+", ".join(failed)+"; retain other outputs for manual join after review")
    if a.resume_sha256:
        checked_join(a,args,paths,doc)
    else:
        pair = {"qnap":paths["qnap"]}
        initial = branch_stamps(pair)
        def check_pair(evidence):
            reviewed_qnap(a, proof[2], evidence)
            JOIN["need"](branch_stamps(pair) == initial, "QNAP pair changed during assembly")
        JOIN["main"](args, before_publish=check_pair)


def prepare_selected(a, roles):
    """Build independently reviewable packages without any cohort join."""
    need = JOIN["need"]
    out = a.output
    need(sys.platform == "linux" and out.is_absolute() and not out.is_relative_to(ROOT)
         and out.parent.resolve(strict=True) == out.parent and not os.path.lexists(out),
         "choose a new directory outside checkout under a private parent")
    parent = directory_id(out.parent)
    packages = ROOT/"bin/packages"
    package_root = directory_id(packages)

    def native_inputs():
        rows, cohort, source = JOIN["linux_build"](a.version,a.revision,out)
        for row in rows:
            JOIN["check"]["artifact"](row,a.revision,cohort["tree"],
                                     cohort["binaries"][row["architecture"]],None)
        return source,rows,cohort

    proof = native_inputs()
    jobs,paths = local_jobs(a,proof,roles)
    check_build_inputs(a,jobs,paths)
    need(directory_id(out.parent) == parent and directory_id(packages) == package_root,
         "build roots changed during review")
    out.mkdir(mode=0o700)
    output = directory_id(out)
    complete, failed = {}, []
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        work = {name:pool.submit(invoke,[sys.executable,"-I","-B",str(ROOT/path),*map(str,flags)])
                for name,(path,flags) in jobs.items()}
        for name,task in work.items():
            try:
                task.result()
                complete.update(retained(a,paths,proof,{name}))
            except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, EOFError,
                    RecursionError, tarfile.TarError, zlib.error, subprocess.SubprocessError) as exc:
                failed.append(name)
                print(name+": "+str(exc),file=sys.stderr)
    need(directory_id(out) == output and directory_id(out.parent) == parent and
         directory_id(packages) == package_root and native_inputs() == proof,
         "build roots or Linux inputs changed; no verified preparation result")
    # Verify again after all independent builders have stopped. Do not write
    # a cohort candidate, approvals, or a partial/resume record here.
    for name in tuple(complete):
        try:
            need(retained(a,paths,proof,{name})[name] == complete[name],"selected package changed")
        except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, EOFError,
                RecursionError, tarfile.TarError, zlib.error, subprocess.SubprocessError) as exc:
            complete.pop(name)
            failed.append(name)
    print(json.dumps({"status":"local-preparation-only","source":a.revision,"tree":proof[2]["tree"],
                      "verified":{name:{"receipt":str(paths[name]),"receiptSHA256":data["receiptSHA256"],
                                        "artifacts":data["artifacts"]} for name,data in complete.items()},
                      "failed":failed},sort_keys=True))
    if failed:
        raise ValueError("selected builders did not all verify; review the private retained outputs")


class Once(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace,self.dest,None) is not None:
            parser.error(option_string+" supplied twice")
        setattr(namespace,self.dest,value)


def preparation_main(argv):
    p = argparse.ArgumentParser(prog="build-platform-cohort.py --prepare-only", allow_abbrev=False,
        description="Build and verify selected local packages; no OpenWrt trust, cohort join, signing or deployment.")
    roles = {
        "docker": (("repository",), (), (), ("frp-archives",)),
        "dsm": (("dsm-amd64-sha256","dsm-arm64-sha256"), ("dsm-stages",), (), ()),
        "qnap": (("qnap-amd64-sha256","qnap-arm64-sha256"), ("qnap-reviews","qdk-deb"),
                 ("qnap-amd64-project-sha256","qnap-arm64-project-sha256"), ("qnap-prepared-projects",)),
        "fnos": (("fnos-lock-sha256",),("fnos-stage","fnpack"), (), ()),
    }
    p.add_argument("--role", choices=tuple(roles), action="append", required=True)
    for k in ("version","revision"):
        p.add_argument("--"+k,action=Once,required=True)
    p.add_argument("--output",type=Path,action=Once,required=True)
    for words,paths,extra_words,extra_paths in roles.values():
        for k in words+extra_words:
            p.add_argument("--"+k,action=Once,default=argparse.SUPPRESS)
        for k in paths+extra_paths:
            p.add_argument("--"+k,type=Path,action=Once,default=argparse.SUPPRESS)
    a = p.parse_args(argv)
    if len(set(a.role)) != len(a.role):
        p.error("select each role once")
    for role,(words,paths,extra_words,extra_paths) in roles.items():
        names = [k.replace("-","_") for k in words+paths]
        extra = [k.replace("-","_") for k in extra_words+extra_paths]
        if role in a.role and not all(hasattr(a,k) for k in names):
            p.error("missing required inputs for "+role)
        if role not in a.role and any(hasattr(a,k) for k in names+extra):
            p.error("input supplied for unselected role "+role)
    pins = [getattr(a,"qnap_"+arch+"_project_sha256",None) for arch in ("amd64","arm64")]
    if hasattr(a,"qnap_prepared_projects") or any(pin is not None for pin in pins):
        if not hasattr(a,"qnap_prepared_projects") or not all(
                isinstance(pin,str) and JOIN["check"]["H"].fullmatch(pin) for pin in pins):
            p.error("select --qnap-prepared-projects and both approved QNAP project digests together")
    try:
        prepare_selected(a,a.role)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, IndexError, EOFError,
            RecursionError, tarfile.TarError, zlib.error, subprocess.SubprocessError) as exc:
        p.exit(1, f"Local package preparation refused: {exc}\n")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--prepare-only"]:
        return preparation_main(argv[1:])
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
    # Omit the key entirely for compatibility with existing interruption records.
    p.add_argument("--frp-archives",type=Path,action=Once,default=argparse.SUPPRESS,metavar="DIR",
                   help="Docker only: absolute directory of both pinned read-only FRP archives. "
                        "Disables network for RUN, not base resolution. Repeat the same selection on resume.")
    p.add_argument("--qnap-prepared-projects",type=Path,action=Once,default=argparse.SUPPRESS,
                   help="archived x86_64 and arm_64 QDK projects instead of flat inputs; retain both review.json files")
    for arch in ("amd64","arm64"):
        p.add_argument("--qnap-"+arch+"-project-sha256",action=Once,default=argparse.SUPPRESS,
                       help="independent original projectSHA256 from prepare-qdk-project.py, not the received tree")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--record-on-failure",action="store_true",
                      help="after a partial failure record only completed and checked outputs in partial.json")
    mode.add_argument("--resume-sha256",action=JOIN["check"]["HandoffPin"],
                      help="one retry with separately approved partial.json SHA-256, same owner, paths, "
                           "checkout and approvals; run missing branches only. A further interruption requires manual join.")
    JOIN["check"]["openwrt_options"](p)
    JOIN["check"]["docker_source_options"](p)
    try:
        args = p.parse_args(argv)
        pins = [getattr(args,"qnap_"+arch+"_project_sha256",None) for arch in ("amd64","arm64")]
        if hasattr(args,"qnap_prepared_projects") or any(pin is not None for pin in pins):
            if not hasattr(args,"qnap_prepared_projects") or not all(
                    isinstance(pin,str) and JOIN["check"]["H"].fullmatch(pin) for pin in pins):
                p.error("select --qnap-prepared-projects and both approved QNAP project digests together")
        assemble(args)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, IndexError, EOFError,
            RecursionError, tarfile.TarError, zlib.error, subprocess.SubprocessError) as exc:
        p.exit(1, f"Parallel assembly refused: {exc}\n")


if __name__ == "__main__":
    main()
