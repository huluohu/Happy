"""Read back the pinned ABI1 or explicitly requested ABI2 forward cases.

Use python3 -IBS scripts/verify-native-forward-traces.py with absolute paths
to --previous (the prior manifest.json) and --bundle (the forward tar.gz).
Obtain both release IDs, next sequence, architecture and all five SHA-256
values separately from the approved build / --native-handoff review, never
from the transfer. --manifest-sha256 is for the NEW manifest. No checkout,
program execution or installation. Default: read only. To receive just the
approved new helper after checking all cases, add --stage-helper-directory
/absolute/empty-private-directory (owned 0700 on Linux with O_TMPFILE and
procfs). Use an exclusive workspace outside any live installation. Require
exit 0 and stagedHelper.status helper_staged_not_executed. A failed sync or
final check can leave a file; preserve it for review, never execute or retry
on the basis of its presence. This checks case references
and bytes only: it does not verify Git ancestry, prove the Go tests ran,
replace the builder or manager's full checks, or authorize migration.
"""
import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import runpy
import sys
import tarfile
import zlib

receiver = runpy.run_path(str(Path(__file__).with_name("receive-native-helper.py")))
forward = runpy.run_path(str(Path(__file__).with_name("build-native-forward-v1.py")))
forward2 = runpy.run_path(str(Path(__file__).with_name("build-native-forward-v2.py")))
check = receiver["check"]
need = receiver["need"]


def subject(doc, arch, release, sequence):
    ceiling = doc["stateWriteCeiling"]
    need(doc["format"] == "happy-native-linux-v1" and doc["cliProfile"] == forward["PROFILE"]
         and type(doc["adapterABI"]) is int and doc["adapterABI"] == 1
         and doc["arch"] == arch and doc["os"] == "linux" and doc["cgoEnabled"] is False
         and doc["isa"] == ("v1" if arch == "amd64" else "v8.0")
         and re.fullmatch(r"go[0-9]+\.[0-9]+(\.[0-9]+)?", doc["goVersion"])
         and type(ceiling) is int and ceiling in (17,18,19)
         and all(type(x) is int for x in doc["stateReadSchemas"])
         and doc["stateReadSchemas"] == [*range(1,13),*range(16,ceiling+1)]
         and doc["releaseId"] == release and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}",release)
         and ".." not in release and type(doc["releaseSequence"]) is int
         and doc["releaseSequence"] == sequence and 0 < sequence < 1 << 53
         and all(check["REV"].fullmatch(doc[k]) for k in ("sourceCommit","sourceTree")), "identity differs")
    rows = check["unique"]([(row["path"],row) for row in doc["files"]])
    product = rows["happy"]["sha256"]
    need(check["H"].fullmatch(product) and rows["happy"]["mode"] == 0o755, "invalid product")
    return dict(sourceCommit=doc["sourceCommit"], sourceTree=doc["sourceTree"],
                binarySHA256=product, cliProfile=doc["cliProfile"])


def subject_v2(doc, arch, release, sequence, *, incoming):
    formats = {"happy-native-linux-forward-v2"} if incoming else forward2["PREDECESSOR_FORMATS"]
    need(doc["format"] in formats and doc["cliProfile"] == "happy-native-restart-v2"
         and type(doc["adapterABI"]) is int and doc["adapterABI"] == 2
         and doc["arch"] == arch and doc["os"] == "linux" and doc["cgoEnabled"] is False
         and doc["isa"] == ("v1" if arch == "amd64" else "v8.0")
         and re.fullmatch(r"go[0-9]+\.[0-9]+(\.[0-9]+)?", doc["goVersion"])
         and type(doc["stateWriteCeiling"]) is int and doc["stateWriteCeiling"] == 36
         and all(type(x) is int for x in doc["stateReadSchemas"])
         and doc["stateReadSchemas"] == [*range(1,13), *range(16,29), *range(31,37)]
         and all(check["REV"].fullmatch(doc[k]) for k in ("sourceCommit","sourceTree"))
         and doc["releaseId"] == release and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", release)
         and ".." not in release and type(doc["releaseSequence"]) is int
         and doc["releaseSequence"] == sequence and 0 < sequence < 1 << 53,
         "ABI2 identity differs")
    if doc["format"] == "happy-native-linux-forward-v2":
        need(release == "forward-v2-"+doc["sourceCommit"] and type(doc["upgradeFrom"]) is list
             and len(doc["upgradeFrom"]) == 1, "forward identity differs")
    else:
        need(doc["upgradeFrom"] == [], "fresh predecessor relation differs")
    rows = check["unique"]([(row["path"],row) for row in doc["files"]])
    for name in ("happy", "happy-native"):
        row = rows[name]
        need(check["H"].fullmatch(row["sha256"]) and type(row["mode"]) is int
             and row["mode"] == 0o755, "expected verified ABI2 binary entry")
    return dict(binarySHA256=rows["happy"]["sha256"], cliProfile=doc["cliProfile"],
                helperSHA256=rows["happy-native"]["sha256"], sourceCommit=doc["sourceCommit"],
                sourceTree=doc["sourceTree"])


def encode_evidence(proof):
    # Go encoding/json uses field order and HTML/line-separator escaping.
    text = json.dumps(proof, ensure_ascii=False, separators=(",",":"), allow_nan=False)
    for ch in "<>&\u2028\u2029":
        text = text.replace(ch, "\\u%04x" % ord(ch))
    return text.encode()


def references_v2(raw, old, new, args):
    proof = check["obj"](raw)
    execution = proof["execution"]
    runner, kernel = execution["runner"], execution["kernel"]
    need(all(isinstance(x,str) and 0 < len(x.encode()) <= 256
             and not re.search(r"[\x00-\x1f\x7f]", x) for x in (runner,kernel))
         and check["REV"].fullmatch(proof["fixtureSourceTree"]), "execution identity differs")
    cases = [dict(name=c["name"], result="pass", traceSHA256=c["traceSHA256"]) for c in proof["cases"]]
    need(sorted(c["name"] for c in cases) == sorted(forward2["CASES"])
         and all(check["H"].fullmatch(c["traceSHA256"]) for c in cases)
         and len({c["traceSHA256"] for c in cases}) == len(cases), "ABI2 case roster differs")
    canonical = dict(arch=args.arch, candidate=new, candidateReleaseId=args.release_id, cases=cases,
                     execution=dict(runner=runner,os="linux",kernel=kernel,arch=args.arch),
                     executionKind="actual-binaries", fixtureSourceTree=proof["fixtureSourceTree"],
                     fixtureSuite="native-forward-v2", format="happy-native-forward-evidence-v2",
                     old=old, oldManifestSHA256=args.previous_sha256, oldReleaseId=args.previous_id,
                     os="linux", verdict="pass")
    need(encode_evidence(canonical) == raw, "ABI2 compatibility evidence differs")
    return {"compatibility/traces/"+c["traceSHA256"]+".log":c["traceSHA256"] for c in cases}


def references(raw, old, new, arch):
    proof = check["obj"](raw)
    execution = proof["execution"]
    runner, kernel = execution["runner"], execution["kernel"]
    need(all(isinstance(x,str) and 0 < len(x.encode()) <= 256 and not re.search(r"[\x00-\x1f\x7f]",x)
             for x in (runner,kernel)) and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}",proof["fixtureSourceTree"]),
         "execution identity differs")
    cases = [dict(name=c["name"],result="pass",traceSHA256=c["traceSHA256"]) for c in proof["cases"]]
    need(sorted(c["name"] for c in cases) == sorted(forward["CASES"])
         and all(check["H"].fullmatch(c["traceSHA256"]) for c in cases), "case roster differs")
    canonical = dict(format="happy-forward-evidence-v1",old=old,new=new,os="linux",arch=arch,
                     fixtureSuite="native-forward-v1",fixtureSourceTree=proof["fixtureSourceTree"],
                     executionKind="actual-binaries",execution=dict(runner=runner,os="linux",kernel=kernel,arch=arch),
                     cases=cases,verdict="pass")
    need(encode_evidence(canonical) == raw, "noncanonical or mismatched compatibility evidence")
    return {"compatibility/traces/"+c["traceSHA256"]+".log":c["traceSHA256"] for c in cases}


def verify(args):
    abi2 = getattr(args, "abi2", False)
    prefix = r"forward-v2-[0-9a-f]{40}" if abi2 else r"forward-v1-[0-9a-f]{48}"
    need(re.fullmatch(prefix,args.release_id)
         and args.previous_id != args.release_id, "forward release required")
    with ExitStack() as stack:
        paths = (args.previous,args.bundle)
        descriptors = [receiver["held"](stack,p,False) for p in paths]
        identity = receiver["identity"]
        initial = list(map(identity,descriptors))
        before, stream = [stack.enter_context(os.fdopen(fd,"rb",closefd=False)) for fd in descriptors]
        previous = before.read((256 << 10)+1)
        need(len(previous) <= 256 << 10 and sha256(previous).hexdigest()==args.previous_sha256,
             "different predecessor")
        previous_doc = check["obj"](previous)
        old = (subject_v2(previous_doc,args.arch,args.previous_id,args.sequence-1,incoming=False)
               if abi2 else subject(previous_doc,args.arch,args.previous_id,args.sequence-1))
        receiver["read_helper"](stream,args.arch,args.bundle_sha256,args.helper_sha256,forward_v2=abi2)
        stream.seek(0)
        with tarfile.open(fileobj=stream,mode="r:gz",tarinfo=receiver["Regular"]) as archive:
            def member(name,pin,limit):
                with check["select"](archive,name,limit) as part:
                    data = part.read()
                need(archive.getmember(name).mode == 0o644 and sha256(data).hexdigest()==pin,
                     "different reviewed member")
                return data

            doc = check["obj"](member("manifest.json",args.manifest_sha256,256 << 10))
            new = (subject_v2(doc,args.arch,args.release_id,args.sequence,incoming=True)
                   if abi2 else subject(doc,args.arch,args.release_id,args.sequence))
            ceiling = 36 if abi2 else 19
            need(old["sourceCommit"] != new["sourceCommit"] and old["binarySHA256"] != new["binarySHA256"]
                 and doc["stateWriteCeiling"] == ceiling and doc["upgradeFrom"] == [dict(
                     releaseId=args.previous_id,binarySHA256=old["binarySHA256"],
                     compatibilityEvidenceSHA256=args.evidence_sha256)], "different forward relation")
            evidence = "compatibility/"+old["binarySHA256"]+"/"+new["binarySHA256"]+".json"
            raw = member(evidence,args.evidence_sha256,128 << 10)
            wanted = references_v2(raw,old,new,args) if abi2 else references(raw,old,new,args.arch)
            wanted[evidence] = args.evidence_sha256
            rows = {row["path"]:row for row in doc["files"] if row["path"].startswith("compatibility/")}
            need(rows.keys()==wanted.keys(), "unexpected compatibility members")
            for item in archive:
                if item.name in wanted:
                    pin = wanted[item.name]
                    row = rows[item.name]
                    need(type(row["size"]) is int and type(row["mode"]) is int and
                         row == dict(path=item.name,sha256=pin,size=item.size,mode=0o644), "receipt differs")
                    if item.name != evidence:
                        member(item.name,pin,1 << 20)

        def unchanged():
            with ExitStack() as current:
                need(initial == list(map(identity, descriptors)) ==
                     [identity(receiver["held"](current, p, False)) for p in paths], "input replaced")

        unchanged()
        extra = {}
        if getattr(args, "stage_helper_directory", None) is not None:
            selected = argparse.Namespace(bundle=args.bundle, arch=args.arch, bundle_sha256=args.bundle_sha256,
                                          helper_sha256=args.helper_sha256, directory=args.stage_helper_directory)
            extra["stagedHelper"] = receiver["receive"](selected, review_guard=unchanged, forward_v2=abi2)
    return dict(status="abi2-forward-traces-read-back" if abi2 else "abi1-forward-traces-read-back",
                cases=len((forward2 if abi2 else forward)["CASES"]),
                architecture=args.arch,releaseId=args.release_id,releaseSequence=args.sequence,
                archiveSHA256=args.bundle_sha256,compatibilityEvidenceSHA256=args.evidence_sha256,
                ancestryVerified=False,runtimeVerified=False,upgradeAuthorized=False, **extra)


def main():
    parser = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    def option(name,**kwargs):
        parser.add_argument("--"+name,required=True,action=receiver["Once"],**kwargs)
    parser.add_argument("--stage-helper-directory", type=Path, action=receiver["Once"],
                        help="stage only the pinned helper in an existing empty private 0700 directory")
    parser.add_argument("--abi2", action="store_true", help="explicitly select the plain HTTP ABI2 forward profile")
    option("arch",choices=("amd64","arm64"))
    option("previous",type=Path)
    option("bundle",type=Path)
    option("sequence",type=int)
    for name in ("previous-id","release-id","previous-sha256","bundle-sha256",
                 "manifest-sha256","helper-sha256","evidence-sha256"):
        option(name)
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args),sort_keys=True))
    except (ValueError,OSError,KeyError,TypeError,RecursionError,tarfile.TarError,EOFError,zlib.error):
        if args.stage_helper_directory is not None:
            sys.exit("Forward handoff unconfirmed; preserve and inspect the destination before retrying.")
        sys.exit("Forward trace review refused; check approved identities, receipts and case bytes.")


if __name__ == "__main__":
    main()
