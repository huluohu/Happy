#!/usr/bin/env python3
"""Add the missing signed OpenWrt downloads to the already published first Linux release.

  plan    Read only: verify the signed bundle against FEED_SHA256 and list what the
          Release still lacks. Nothing is written and GH_TOKEN is never needed.
  upload  Add exactly those names. Every write is preceded by a fresh read of the
          Release and followed by a readback; an asset that appears with other bytes
          stops the run. Nothing is ever replaced, renamed or deleted.
"""
import http.client
import importlib.util
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
spec = importlib.util.spec_from_file_location("openwrt_release", ROOT/"packaging/native/openwrt-procd/release-feed.py")
feed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(feed)
plan = runpy.run_path(str(HERE/"plan-openwrt-first-append.py"))
require = feed.require
REPO = "huluohu/Happy"


def main(command):
    os.umask(0o077)
    require(command in ("plan", "upload"), "Unexpected command")
    e = os.environ
    version, tmp = e["VERSION"], Path(e["RUNNER_TEMP"]).resolve(strict=True)
    require(e.get("APPEND_VERSION") == version, "Append version differs from the release version")
    feed.checked_append_event(version)
    if command == "upload":
        require(e.get("APPEND_UPLOAD") == "true", "Upload requires the explicit publish input")
    # The signed bundle carries the pinned original commit, not the dispatch commit.
    source = plan["linux"]["SOURCE"]
    pins, _ = feed.append_pins(tmp, version, source)
    route = "repos/"+REPO+"/releases/"+str(plan["RELEASE_ID"])
    append = plan["plan_append"]
    missing = append(release(route), pins)
    if command == "upload":
        for name in list(missing):
            # A failed upload may leave a starter asset. It cannot pass the digest
            # check, so the run stops here instead of replacing it.
            require(append(release(route), pins) == missing, "Release changed during upload; no further uploads sent")
            upload(route, tmp/"openwrt-release"/name)
            missing.remove(name)
            require(append(release(route), pins) == missing, "Upload not confirmed; no further uploads sent")
    print("openwrt_append_missing " + (" ".join(missing) if missing else "none"))
    return 0


def release(route):
    return json.loads(subprocess.check_output(["gh", "api", route], cwd=feed.ROOT, stdin=subprocess.DEVNULL,
                                              stderr=subprocess.DEVNULL, timeout=60))


def upload(route, path):
    feed.regular(path, 64 << 20)
    number = plan["RELEASE_ID"]
    conn = http.client.HTTPSConnection("uploads.github.com", timeout=180)
    try:
        with path.open("rb") as data:
            conn.request("POST", f"/{route}/assets?name={path.name}", data,
                         {"Authorization": "Bearer "+os.environ["GH_TOKEN"],
                          "Content-Type": "application/octet-stream",
                          "Content-Length": str(path.stat().st_size), "User-Agent": "happy-release"})
            response = conn.getresponse()
            require(response.status == 201, "Upload not confirmed: "+path.name)
            require(json.loads(response.read())["name"] == path.name, "Unexpected remote name")
    finally:
        conn.close()


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1]))
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f"OpenWrt append {sys.argv[1]} failed in {Path(exc.cmd[0]).name}, exit {exc.returncode}") from None
    except (ValueError, OSError, KeyError, TypeError, http.client.HTTPException, subprocess.TimeoutExpired) as exc:
        raise SystemExit(f"OpenWrt append {sys.argv[1]} refused: {exc if type(exc) is ValueError else type(exc).__name__}") from None
