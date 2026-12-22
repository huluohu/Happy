#!/usr/bin/env python3
"""UNFINISHED record of the attempts to leave an unresolved job behind with the real managed service.

Neither attempt produced one: the cold inspection counts only state jobs that are running or unknown
and blobs of the flat library that never reached its index. Kept for the next step (see the
linux-native-d2-groundwork evidence).

  stage    on the old managed service (local HTTP management port): reserve a 16 MiB stage, send its
           body, preview the publication and SIGKILL the service while the publication runs, i.e.
           between writing the blob and committing the index. The delay is calibrated over a few
           attempts; each attempt is a real crash during a real publication.
  inspect  run the installed product's read-only cold inspection as the service user
  clear    settle whatever the hard kill left pending, restart the old service so the product
           resolves the leftover itself, confirm by inspection, then stop it
"""
import json, os, subprocess, sys, threading, time
sys.path.insert(0, "/home/guxiaolong/d2")
from d2_api import Client

REL = "/opt/happy/releases/candidate-v2-479caea8b14fc81d9cd80da6b883cd15f5648c7f-9595f938f32d50ca"
OLD = "/home/guxiaolong/d1/stage/happy-native"
SIZE = 16 << 20


def run(*argv):
    return subprocess.run(argv, capture_output=True, text=True, timeout=120)


def outcome(raw):
    try:
        value = json.loads(raw.strip().splitlines()[-1])
        return value if isinstance(value, dict) else {}
    except (ValueError, IndexError):
        return {}


def settle_and_start():
    # After a hard kill the manager keeps the unit in its failed state until an operator clears it;
    # only then can the helper's pending stop be settled.
    if run("systemctl", "is-failed", "happy").stdout.strip() == "failed":
        run("systemctl", "reset-failed", "happy")
    for _ in range(4):
        state = outcome(run(OLD, "diagnose").stdout)
        if state.get("status") == "transaction_pending" and state.get("allowedActions"):
            run(OLD, "settle", "--transaction", state["transactionID"], "--action", state["allowedActions"][0])
            continue
        break
    for _ in range(3):
        if outcome(run(OLD, "start").stdout).get("status") == "running_management_ready":
            return True
        time.sleep(1)
    return False


def inspect(label):
    done = run("runuser", "-u", "happy", "--", REL + "/happy", "--native-restart-inspect-v2")
    try:
        result = json.loads(done.stdout.strip().splitlines()[-1])["result"]["inspection"]
        print("%s: source unresolvedJobs %d (schema %d, services %d), candidate unresolvedJobs %d" % (
            label, result["source"]["unresolvedJobs"], result["source"]["schema"], result["source"]["services"],
            result["candidate"]["unresolvedJobs"]))
        return result["source"]["unresolvedJobs"]
    except (ValueError, KeyError, IndexError):
        print("%s: inspection output %r %r" % (label, done.stdout[-300:], done.stderr[-300:]))
        return -1


def attempt(number, delay):
    if not settle_and_start():
        sys.exit("old service did not start")
    time.sleep(0.5)
    client = Client("/root/d1-lab/owner-password")
    status, _ = client.login()
    status, _, snapshot = client.call("GET", "/api/files")
    status, _, plan = client.call("POST", "/api/files/initialize/preview", {"version": snapshot.get("version", 0) if isinstance(snapshot, dict) else 0})
    if status == 200 and isinstance(plan, dict) and plan.get("id"):
        client.call("POST", "/api/files/initialize/execute", {"planId": plan["id"], "key": "k-" + "a" * 32})
        status, _, snapshot = client.call("GET", "/api/files")
    status, _, stage = client.call("POST", "/api/files/stages", {"name": "lab-crash-%d.bin" % number, "bytes": SIZE})
    if status != 201:
        sys.exit("stage not reserved: %d %s" % (status, stage))
    status, _, stage = client.call("POST", "/api/files/stages/body", raw=b"\0" * SIZE,
                                   extra={"Content-Type": "application/octet-stream"})
    if status != 200 or not isinstance(stage, dict) or stage.get("status") != "ready":
        sys.exit("stage body not accepted: %d %s" % (status, str(stage)[:200]))
    status, _, snapshot = client.call("GET", "/api/files")
    status, _, plan = client.call("POST", "/api/files/preview", {"operation": "publish", "version": snapshot["version"], "stageId": stage["id"]})
    if status != 200 or not isinstance(plan, dict):
        sys.exit("publication not previewed: %d %s" % (status, str(plan)[:200]))
    answer = {}

    def publish():
        answer["status"], _, answer["receipt"] = client.call("POST", "/api/files/execute", {"planId": plan["id"], "key": "k-" + "b" * 32})

    thread = threading.Thread(target=publish)
    thread.start()
    time.sleep(delay)
    pid = run("systemctl", "show", "happy", "-p", "MainPID", "--value").stdout.strip()
    run("systemctl", "kill", "--signal=KILL", "happy")
    thread.join(5)
    time.sleep(0.5)
    receipt = answer.get("receipt") if not thread.is_alive() else "no answer before the kill"
    unresolved = inspect("attempt %d (kill after %.0f ms, pid %s)" % (number, delay * 1000, pid))
    print("  publication answer: %s" % (json.dumps(receipt)[:160] if receipt else receipt))
    return unresolved


def stage():
    for number, delay in enumerate((0.02, 0.04, 0.06, 0.08, 0.01, 0.03, 0.05, 0.12, 0.005, 0.015, 0.1, 0.15), 1):
        if attempt(number, delay) > 0:
            print("unresolved publication left behind on attempt %d" % number)
            return 0
    print("no attempt left an unresolved publication behind")
    return 1


def clear():
    if not settle_and_start():
        sys.exit("old service did not start")
    time.sleep(2)
    unresolved = inspect("inspection after the old service restarted")
    run(OLD, "stop")
    return 0 if unresolved == 0 else 1


{"stage": stage, "inspect": lambda: inspect("cold inspection") or 0, "clear": clear}[sys.argv[1]]()
