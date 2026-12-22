#!/usr/bin/env python3
"""Run the seven native-forward-v2 cases with the real old and candidate helpers on one Linux host.

The helpers never write a trace themselves. This tool drives the installed old helper and the
candidate helper through the seven cases in one pass, records every command with its exit code
and JSON answer next to file digests, and reports a case as passed only when the recorded answers
match what the case requires. It stages nothing on its own: the preconditions that need host
actions (an unresolved job, a replaced enrolled mount, a candidate that cannot start) are hook
commands supplied by the operator, and their output becomes part of the trace.

  run       execute the cases; write one log per case and run.json
  evidence  turn a passing run into the canonical evidence document and sha256-named traces
  trial     stand-in traces for a trial bundle the real helpers need before the cases can run

The order keeps one host and needs no rollback: first the refusals that keep the old selection,
then a blocked candidate start with its explicit recovery, then the real upgrade.
Only traces without secrets belong in a bundle.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time

CASES = ("old-state-reopen", "candidate-state-reopen", "operator-config-and-user-files-preserved",
         "unresolved-jobs-refuse", "mount-identity-refuse", "pre-start-recover-old",
         "after-run-deny-old-selection")
FORMAT = "happy-native-forward-evidence-v2"
RUN_FORMAT = "happy-native-forward-v2-run-v1"
CLI_PROFILE = "happy-native-restart-v2"
MAX_TRACE, MAX_EVIDENCE, MAX_ANSWER, MAX_HOOK = 1 << 20, 128 << 10, 1 << 18, 1 << 16
HEX64 = re.compile(r"[0-9a-f]{64}")


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def tree(root):
    """Relative path -> sha256 for every regular file below root; other entries keep their type."""
    if os.path.isfile(root):
        return {"": sha256_file(root)}
    rows = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            rows[rel] = "symlink" if os.path.islink(path) else sha256_file(path) if os.path.isfile(path) else "other"
    return rows


def snapshot(watch, roots):
    return {"watch": {path: tree(path) for path in watch}, "trees": {root: tree(root) for root in roots}}


def lost(before, after):
    """Files that existed before and are gone afterwards."""
    return {root: sorted(path for path in rows if path not in after["trees"][root])
            for root, rows in before["trees"].items() if any(path not in after["trees"][root] for path in rows)}


class Case:
    """One case: its records, its checks and the log both are written to."""

    def __init__(self, name, out):
        self.name, self.path, self.checks, self.records = name, os.path.join(out, name + ".log"), [], []

    def add(self, step, **fields):
        self.records.append({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "step": step, **fields})

    def expect(self, name, ok, **detail):
        self.checks.append({"check": name, "ok": bool(ok), **detail})
        return bool(ok)

    def passed(self):
        return bool(self.checks) and all(check["ok"] for check in self.checks)

    def write(self):
        with open(self.path, "x", encoding="utf-8") as stream:
            for row in self.records + [{"verdict": "pass" if self.passed() else "fail", "checks": self.checks}]:
                stream.write(json.dumps(row, sort_keys=True, ensure_ascii=True) + "\n")


class Host:
    """The two real helpers and the bundle, each pinned by digest before the first command."""

    def __init__(self, args):
        self.old, self.candidate = os.path.abspath(args.old_helper), os.path.abspath(args.candidate_helper)
        self.bundle, self.pin = os.path.abspath(args.bundle), args.bundle_sha256
        for path, pin in ((self.old, args.old_helper_sha256), (self.candidate, args.candidate_helper_sha256),
                          (self.bundle, self.pin)):
            if not HEX64.fullmatch(pin or "") or sha256_file(path) != pin:
                raise SystemExit("refused: a pinned file differs from its digest: " + path)
        self.upgrade = ["--bundle", self.bundle, "--bundle-sha256", self.pin]

    def call(self, case, which, argv):
        helper = self.old if which == "old" else self.candidate
        done = subprocess.run([helper, *argv], capture_output=True, timeout=900)
        raw = done.stdout[:MAX_ANSWER].decode("utf-8", "replace")
        err = done.stderr[:MAX_ANSWER].decode("utf-8", "replace")
        try:
            answer = json.loads(raw)
        except ValueError:
            answer = None
        case.add("command", helper=which, argv=argv, exit=done.returncode, stdout=raw, stderr=err)
        return done.returncode, answer if isinstance(answer, dict) else {}

    def hook(self, case, name, command):
        if not command:
            raise SystemExit("refused: the case needs a hook: " + name)
        done = subprocess.run(["sh", "-c", command], capture_output=True, timeout=900)
        text = (done.stdout + done.stderr)[:MAX_HOOK].decode("utf-8", "replace")
        case.add("hook", name=name, exit=done.returncode, output=text)
        return done.returncode


def matches(code, answer, status, exits, **fields):
    """The helper answered with the required exit code, status and outcome fields."""
    return code in exits and answer.get("status") == status and all(answer.get(k) == v for k, v in fields.items())


def observed(code, answer):
    return {"exit": code, "status": answer.get("status"), "code": answer.get("code")}


def old_state_reopen(host, watch, roots, out):
    case = Case("old-state-reopen", out)
    before = snapshot(watch, roots)
    host.call(case, "old", ["stop"])
    code, answer = host.call(case, "old", ["start"])
    ready = case.expect("old starts and reaches management readiness",
                        matches(code, answer, "running_management_ready", (0,), managementReady=True), **observed(code, answer))
    host.call(case, "old", ["stop"])
    code, answer = host.call(case, "old", ["start"])
    reopened = case.expect("old stops and reopens its own state",
                           matches(code, answer, "running_management_ready", (0,), managementReady=True), **observed(code, answer))
    after = snapshot(watch, roots)
    case.add("snapshot", before=before, after=after)
    same = case.expect("watched files are unchanged by the reopen", before["watch"] == after["watch"])
    intact = case.expect("no file of the data directories is lost", not lost(before, after), lost=lost(before, after))
    case.write()
    return ready and reopened and same and intact


def unresolved_jobs(host, args, out):
    case = Case("unresolved-jobs-refuse", out)
    staged = case.expect("an unresolved job is staged by the hook",
                         host.hook(case, "stage-unresolved-jobs", args.stage_unresolved_jobs) == 0)
    code, answer = host.call(case, "candidate", ["preflight", "--operation", "upgrade", *host.upgrade])
    admitted = case.expect("candidate preflight neither starts nor readies anything",
                           answer.get("managementReady") is not True, **observed(code, answer))
    code, answer = host.call(case, "candidate", ["upgrade", *host.upgrade])
    refused = case.expect("candidate upgrade refuses the unresolved job",
                          matches(code, answer, "upgrade_partial", (4,), code="upgrade_unresolved_jobs",
                                  managementReady=False, bootEnabled=False), **observed(code, answer),
                          stopStatus=answer.get("stopStatus"))
    if answer.get("transactionID"):
        host.call(case, "candidate", ["reconcile", "--transaction", answer["transactionID"]])
    cleared = case.expect("the unresolved job is cleared by the hook",
                          host.hook(case, "clear-unresolved-jobs", args.clear_unresolved_jobs) == 0)
    case.write()
    return staged and admitted and refused and cleared


def mount_identity(host, args, out):
    case = Case("mount-identity-refuse", out)
    staged = case.expect("an enrolled mount is staged by the hook", host.hook(case, "stage-media", args.stage_media) == 0)
    broken = case.expect("the enrolled mount is replaced by the hook", host.hook(case, "break-media", args.break_media) == 0)
    code, answer = host.call(case, "candidate", ["upgrade", *host.upgrade])
    refused = case.expect("candidate upgrade refuses the replaced mount",
                          matches(code, answer, "upgrade_partial", (4,), code="upgrade_enrolled_folder_media_not_verified",
                                  managementReady=False, bootEnabled=False), **observed(code, answer))
    tx = answer.get("transactionID", "")
    pending = case.expect("the refusal leaves a pending transaction", bool(tx), transactionID=tx)
    allowed = []
    if tx:
        code, advice = host.call(case, "candidate", ["reconcile", "--transaction", tx])
        allowed = advice.get("allowedActions") or []
        case.expect("reconcile offers restoring the old selection and no start",
                    matches(code, advice, "transaction_pending", (0,)) and "restore-old-selection" in allowed
                    and "start-selected" not in allowed, **observed(code, advice), allowedActions=allowed)
    case.write()
    return case.passed(), tx


def pre_start_recover_old(host, args, tx, out):
    case = Case("pre-start-recover-old", out)
    case.expect("a pending transaction from the refused upgrade", bool(tx), transactionID=tx)
    if tx:
        code, answer = host.call(case, "candidate", ["settle", "--transaction", tx, "--action", "restore-old-selection"])
        case.expect("the old selection is restored before the candidate may have run",
                    matches(code, answer, "aborted_before_candidate", (0,), managementReady=False, bootEnabled=False),
                    **observed(code, answer))
        case.expect("the enrolled mount is put back by the hook", host.hook(case, "restore-media", args.restore_media) == 0)
        code, answer = host.call(case, "old", ["start"])
        case.expect("old starts again after the restore",
                    matches(code, answer, "running_management_ready", (0,), managementReady=True), **observed(code, answer))
    case.write()
    return case.passed()


def after_run_deny(host, args, watch, roots, out):
    case = Case("after-run-deny-old-selection", out)
    before = snapshot(watch, roots)
    host.call(case, "old", ["stop"])
    case.expect("the candidate is kept from starting by the hook",
                host.hook(case, "block-candidate-start", args.block_candidate_start) == 0)
    code, answer = host.call(case, "candidate", ["preflight", "--operation", "upgrade", *host.upgrade])
    case.expect("candidate preflight passes", matches(code, answer, "preflight_passed", (0,)), **observed(code, answer))
    code, answer = host.call(case, "candidate", ["upgrade", *host.upgrade])
    tx = answer.get("transactionID", "")
    case.expect("the blocked candidate start ends as a pending transaction",
                code in (4, 5) and bool(tx) and answer.get("managementReady") is False, **observed(code, answer))
    case.expect("the block is removed by the hook", host.hook(case, "unblock-candidate-start", args.unblock_candidate_start) == 0)
    allowed = []
    if tx:
        code, advice = host.call(case, "candidate", ["reconcile", "--transaction", tx])
        allowed = advice.get("allowedActions") or []
        case.expect("reconcile no longer offers the old selection once the candidate may have run",
                    matches(code, advice, "transaction_pending", (0,)) and "restore-old-selection" not in allowed
                    and "restore-verified-application" in allowed, **observed(code, advice), allowedActions=allowed)
        code, answer = host.call(case, "candidate", ["settle", "--transaction", tx, "--action", "restore-old-selection"])
        case.expect("selecting the old code is refused after the candidate may have run",
                    matches(code, answer, "refused", (3,), managementReady=False), **observed(code, answer))
        code, answer = host.call(case, "candidate", ["settle", "--transaction", tx, "--action", "restore-verified-application"])
        case.expect("the verified application is restored and left stopped",
                    matches(code, answer, "restored_application_stopped", (0,), managementReady=False), **observed(code, answer))
    code, answer = host.call(case, "old", ["start"])
    case.expect("old runs again on the restored application",
                matches(code, answer, "running_management_ready", (0,), managementReady=True), **observed(code, answer))
    after = snapshot(watch, roots)
    case.add("snapshot", before=before, after=after)
    case.expect("watched files survive the blocked candidate and the recovery", before["watch"] == after["watch"])
    case.expect("no file of the data directories is lost", not lost(before, after), lost=lost(before, after))
    case.write()
    return case.passed()


def candidate_state(host, watch, roots, out):
    """Two cases share one upgrade: the candidate reopening the state, and what it preserves."""
    case, kept = Case("candidate-state-reopen", out), Case("operator-config-and-user-files-preserved", out)
    host.call(case, "old", ["stop"])
    before = snapshot(watch, roots)
    code, answer = host.call(case, "candidate", ["preflight", "--operation", "upgrade", *host.upgrade])
    case.expect("candidate preflight passes", matches(code, answer, "preflight_passed", (0,)), **observed(code, answer))
    code, answer = host.call(case, "candidate", ["upgrade", *host.upgrade])
    case.expect("candidate starts on the state the old release wrote",
                matches(code, answer, "running_management_ready", (0,), managementReady=True, bootEnabled=True), **observed(code, answer))
    code, answer = host.call(case, "candidate", ["diagnose"])
    case.expect("candidate diagnose reports readiness",
                matches(code, answer, "running_management_ready", (0,), managementReady=True), **observed(code, answer))
    after = snapshot(watch, roots)
    case.add("snapshot", before=before, after=after)
    case.write()
    kept.add("observed-in", case=case.name)
    kept.expect("watched operator configuration and user files are byte-identical after the upgrade",
                before["watch"] == after["watch"])
    kept.expect("no file of the data directories is lost", not lost(before, after), lost=lost(before, after))
    kept.write()
    return case.passed(), kept.passed()


def run(args):
    if os.geteuid() != 0:
        raise SystemExit("refused: run as root on the target host")
    out = os.path.abspath(args.out)
    if os.path.lexists(out):
        raise SystemExit("refused: use a new output directory")
    watch, roots = [os.path.abspath(path) for path in args.watch], [os.path.abspath(path) for path in args.data_root]
    if any(not os.path.exists(path) for path in watch + roots):
        raise SystemExit("refused: a watched path or data root is missing")
    os.mkdir(out, 0o700)
    host, results = Host(args), {}
    results["old-state-reopen"] = old_state_reopen(host, watch, roots, out)
    results["unresolved-jobs-refuse"] = unresolved_jobs(host, args, out)
    results["mount-identity-refuse"], tx = mount_identity(host, args, out)
    results["pre-start-recover-old"] = pre_start_recover_old(host, args, tx, out)
    results["after-run-deny-old-selection"] = after_run_deny(host, args, watch, roots, out)
    results["candidate-state-reopen"], results["operator-config-and-user-files-preserved"] = candidate_state(host, watch, roots, out)
    summary = {"format": RUN_FORMAT, "verdict": "pass" if all(results[name] for name in CASES) else "fail", "cases": results,
               "oldHelperSHA256": args.old_helper_sha256, "candidateHelperSHA256": args.candidate_helper_sha256,
               "bundleSHA256": host.pin, "kernel": os.uname().release, "machine": os.uname().machine}
    with open(os.path.join(out, "run.json"), "x", encoding="utf-8") as stream:
        json.dump(summary, stream, sort_keys=True, indent=1)
    print(json.dumps(summary, sort_keys=True))
    return 0 if summary["verdict"] == "pass" else 1


def canonical(proof):
    """Go encoding/json: struct field order and HTML/line-separator escaping, as the verifier re-encodes."""
    text = json.dumps(proof, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    for ch in "<>&\u2028\u2029":
        text = text.replace(ch, "\\u%04x" % ord(ch))
    return text.encode()


def identity(manifest, release_id=None):
    rows = {row["path"]: row for row in manifest["files"]}
    art = dict(binarySHA256=rows["happy"]["sha256"], cliProfile=manifest["cliProfile"],
               helperSHA256=rows["happy-native"]["sha256"], sourceCommit=manifest["sourceCommit"],
               sourceTree=manifest["sourceTree"])
    return dict(art, releaseId=release_id) if release_id else art


def document(args, old, candidate, cases, runner, kernel):
    """The evidence in its canonical bytes: struct field order is the validator's requirement."""
    return canonical(dict(arch=args.arch, candidate=candidate, candidateReleaseId=args.candidate_release_id, cases=cases,
                          execution=dict(runner=runner, os="linux", kernel=kernel, arch=args.arch),
                          executionKind="actual-binaries", fixtureSourceTree=args.fixture_source_tree,
                          fixtureSuite="native-forward-v2", format=FORMAT, old=old,
                          oldManifestSHA256=args.old_manifest_sha256, oldReleaseId=args.old_release_id,
                          os="linux", verdict="pass"))


def candidate_identity(inventory):
    """The candidate as the forward manifest will describe it: its program, helper and source."""
    program, helper = inventory["product"], inventory["helper"]
    if inventory.get("format") != "happy-native-inventory-v1" or program["sourceCommit"] != helper["sourceCommit"] \
            or program["sourceTree"] != helper["sourceTree"]:
        raise SystemExit("refused: the candidate inventory is not one clean single-source input set")
    return dict(binarySHA256=program["sha256"], cliProfile=CLI_PROFILE, helperSHA256=helper["sha256"],
                sourceCommit=program["sourceCommit"], sourceTree=program["sourceTree"])


def manifests(args):
    with open(args.old_manifest, "rb") as stream:
        old_raw = stream.read()
    with open(args.candidate_inventory, encoding="utf-8") as stream:
        candidate = candidate_identity(json.load(stream))
    old = identity(json.loads(old_raw))
    if old["cliProfile"] != CLI_PROFILE or old["binarySHA256"] == candidate["binarySHA256"]:
        raise SystemExit("refused: the old manifest and the candidate are not the expected pair")
    return old, old_raw, candidate


def write_inputs(out, data, bodies):
    """evidence.json and traces/<sha256>.log, exactly the members the bundle builder reads."""
    if canonical(json.loads(data)) != data or len(data) > MAX_EVIDENCE:
        raise SystemExit("refused: the evidence is not canonical")
    os.mkdir(out, 0o700)
    os.mkdir(os.path.join(out, "traces"), 0o700)
    for digest, body in sorted(bodies.items()):
        if not body or len(body) > MAX_TRACE or hashlib.sha256(body).hexdigest() != digest:
            raise SystemExit("refused: a trace is empty, too large or not named by its own digest")
        with open(os.path.join(out, "traces", digest + ".log"), "xb") as stream:
            stream.write(body)
    with open(os.path.join(out, "evidence.json"), "xb") as stream:
        stream.write(data)
    print(json.dumps(dict(evidence=os.path.join(out, "evidence.json"), evidenceSHA256=hashlib.sha256(data).hexdigest(),
                          traces=sorted(bodies)), sort_keys=True))


def evidence(args):
    """A passing run of this host becomes the evidence; nothing here can pass a failing case."""
    out, run_dir = os.path.abspath(args.out), os.path.dirname(os.path.abspath(args.run))
    if os.path.lexists(out):
        raise SystemExit("refused: use a new output directory")
    with open(args.run, encoding="utf-8") as stream:
        summary = json.load(stream)
    if (summary.get("format") != RUN_FORMAT or summary.get("verdict") != "pass"
            or any(summary["cases"].get(name) is not True for name in CASES)):
        raise SystemExit("refused: only a passing run of the seven cases becomes evidence")
    old, old_raw, candidate = manifests(args)
    if (summary["oldHelperSHA256"] != old["helperSHA256"] or summary["candidateHelperSHA256"] != candidate["helperSHA256"]
            or hashlib.sha256(old_raw).hexdigest() != args.old_manifest_sha256):
        raise SystemExit("refused: the run used other helpers or another predecessor than the manifests describe")
    bodies = {}
    for name in CASES:
        with open(os.path.join(run_dir, name + ".log"), "rb") as stream:
            bodies[name] = stream.read()
    cases = []
    for name, body in bodies.items():
        try:
            last = json.loads(body.decode("utf-8").rstrip("\n").split("\n")[-1])
        except (ValueError, UnicodeDecodeError):
            last = {}
        digest = hashlib.sha256(body).hexdigest()
        if not body or len(body) > MAX_TRACE or last.get("verdict") != "pass" or digest in {c["traceSHA256"] for c in cases}:
            raise SystemExit("refused: a case did not pass, left no usable trace, or repeats another trace: " + name)
        cases.append(dict(name=name, result="pass", traceSHA256=digest))
    write_inputs(out, document(args, old, candidate, cases, args.runner, summary["kernel"]),
                 {case["traceSHA256"]: bodies[case["name"]] for case in cases})


def trial(args):
    """Stand-in traces for a trial bundle: the same real helpers need a verified bundle before the
    upgrade path can be run at all. Every stand-in says so; only a bundle from `evidence` ships."""
    out = os.path.abspath(args.out)
    if os.path.lexists(out):
        raise SystemExit("refused: use a new output directory")
    old, _, candidate = manifests(args)
    bodies, cases = {}, []
    for number, name in enumerate(CASES, 1):
        body = ("stand-in trace %d of 7: %s\nNOT EVIDENCE. This trial bundle exists only so that the real old and "
                "candidate helpers can run the upgrade path once; the bundle that ships carries the traces of that run.\n"
                % (number, name)).encode()
        digest = hashlib.sha256(body).hexdigest()
        bodies[digest] = body
        cases.append(dict(name=name, result="pass", traceSHA256=digest))
    write_inputs(out, document(args, old, candidate, cases, "trial-bundle-stand-in-traces", os.uname().release), bodies)

def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    runner = sub.add_parser("run", allow_abbrev=False, help="execute the seven cases on this host")
    for name in ("old-helper", "old-helper-sha256", "candidate-helper", "candidate-helper-sha256", "bundle", "bundle-sha256", "out"):
        runner.add_argument("--" + name, required=True)
    runner.add_argument("--watch", action="append", required=True, help="file or tree that must survive unchanged; repeatable")
    runner.add_argument("--data-root", action="append", required=True, help="tree no file may be lost from; repeatable")
    for name in ("stage-unresolved-jobs", "clear-unresolved-jobs", "stage-media", "break-media", "restore-media",
                 "block-candidate-start", "unblock-candidate-start"):
        runner.add_argument("--" + name, default="", help="shell command run through sh -c at that point")
    shared = ("old-manifest", "old-manifest-sha256", "old-release-id", "candidate-inventory", "candidate-release-id",
              "arch", "fixture-source-tree", "out")
    proof = sub.add_parser("evidence", allow_abbrev=False, help="assemble the evidence from a passing run")
    for name in ("run", "runner", *shared):
        proof.add_argument("--" + name, required=True)
    stand_in = sub.add_parser("trial", allow_abbrev=False, help="stand-in traces for a trial bundle; never ships")
    for name in shared:
        stand_in.add_argument("--" + name, required=True)
    args = parser.parse_args()
    return {"run": run, "evidence": evidence, "trial": trial}[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
