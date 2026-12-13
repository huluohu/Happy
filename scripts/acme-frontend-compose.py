#!/usr/bin/env python3
"""Opt-in private Linux Compose for an existing approved dual-site HTTPS frontend."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

DOCKER = ("/usr/bin/docker", "--host", "unix:///var/run/docker.sock")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
MARKER = b"happy-private-acme-v1\n"


def normalized(value):
    if not re.fullmatch(r"/[A-Za-z0-9_./-]{1,2047}", value) or value.startswith("//") or os.path.normpath(value) != value:
        raise ValueError("expected a normalized absolute custody path")
    return Path(value)


class Once(argparse.Action):
    """Do not collapse multiple reviewed inputs into the last value."""
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"{option_string} may only be supplied once")
        setattr(namespace, self.dest, values)


def args(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("check", "up", "ps", "down", "outcome"))
    p.add_argument("--project", action=Once)
    p.add_argument("--image", action=Once, required=True, help="pinned local Happy sha256 image ID")
    p.add_argument("--namespace", action=Once, help="existing network-none container name or ID")
    p.add_argument("--root", action=Once, required=True, type=normalized, help="dedicated private custody directory")
    p.add_argument("--data", action=Once, type=normalized)
    p.add_argument("--profile", action=Once, type=normalized)
    p.add_argument("--listen", action=Once)
    p.add_argument("--policy", action=Once, type=normalized)
    a = p.parse_args(argv)
    if a.project is None:
        a.project = "happy-acme-frontend"
    if not re.fullmatch(r"happy-acme(?:-[a-z0-9][a-z0-9-]{0,38})?", a.project):
        raise ValueError("project must use the independent happy-acme prefix")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", a.image):
        raise ValueError("a pinned local image ID is required")
    # An offline outcome does not enter the frontend or open its state.
    # Keep the original full invocation strict, including for outcome.
    frontend = (a.namespace, a.data, a.profile, a.listen)
    cold = a.action == "outcome" and all(v is None for v in frontend)
    if not cold:
        if any(v is None for v in frontend):
            raise ValueError("namespace, data, profile and listen must be provided together")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,126}", a.namespace):
            raise ValueError("a single namespace container is required")
        m = re.fullmatch(r"127\.0\.0\.1:([1-9][0-9]{3,4})", a.listen)
        if not m or not 1024 <= int(m[1]) <= 65535:
            raise ValueError("management must use IPv4 loopback on a high port")
    paths = (a.data, a.profile, a.policy)
    if len(a.root.parts) < 3 or any(a.root not in x.parents for x in paths if x is not None):
        raise ValueError("data and approval paths must be below the dedicated root")
    if (a.action == "outcome") != (a.policy is not None):
        raise ValueError("only outcome requires --policy")
    return a


def private(p, mode, kind):
    s = p.lstat()
    if (s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode)) != (10001, 10001, mode) or not kind(s.st_mode):
        raise ValueError("owner-private custody must use UID:GID 10001:10001 and exact permissions")
    if stat.S_ISREG(s.st_mode) and s.st_nlink != 1:
        raise ValueError("custody files may not be hard links")
    if p.resolve(strict=True) != p:
        raise ValueError("custody paths may not use symbolic links")
    return s


def verify_outcome_source(a, approved):
    # The complete dual-site command names one particular renewal policy.
    # Bind that reference without opening the policy, TLS inputs or journals.
    def identity(s):
        return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
                s.st_size, s.st_mtime_ns, s.st_ctime_ns)

    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("ambiguous frontend profile")
        return obj

    limit = 16 << 10
    with a.profile.open("rb") as f:
        if not 0 < approved.st_size <= limit or identity(os.fstat(f.fileno())) != identity(approved):
            raise ValueError("frontend profile unavailable")
        raw = f.read(limit + 1)
        if (len(raw) != approved.st_size or identity(os.fstat(f.fileno())) != identity(approved)
                or identity(private(a.profile, 0o600, stat.S_ISREG)) != identity(approved)):
            raise ValueError("frontend profile changed")
    try:
        profile = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise ValueError("invalid frontend profile") from None
    sites = profile.get("sites") if isinstance(profile, dict) else None
    if (not isinstance(sites, list) or len(sites) != 2 or type(profile.get("version")) is not int
            or profile["version"] != 1 or set(profile) != {"version", "sites", "listen"}):
        raise ValueError("expected the original dual-site frontend profile")
    policies = []
    for site in sites:
        if (not isinstance(site, dict) or not {"host", "tlsInput", "leafSHA256"} <= set(site)
                or set(site) - {"host", "tlsInput", "leafSHA256", "http01", "renewalPolicy", "mappingDirectory"}
                or not all(isinstance(v, str) for v in site.values())
                or bool(site.get("renewalPolicy")) != bool(site.get("http01"))):
            raise ValueError("invalid frontend site")
        if site.get("renewalPolicy"):
            policies.append(site["renewalPolicy"])
    if policies != [str(a.policy)]:
        raise ValueError("outcome requires the renewal policy referenced by this frontend")


def verify_custody(a):
    private(a.root, 0o700, stat.S_ISDIR)
    marker = a.root / ".happy-acme-root"
    private(marker, 0o600, stat.S_ISREG)
    with marker.open("rb") as f:
        if f.read(len(MARKER) + 1) != MARKER:
            raise ValueError("the marker does not identify this dedicated custody directory")
    if a.action == "outcome" and a.data is None:
        private(a.policy, 0o600, stat.S_ISREG)
        return
    if a.action not in ("ps", "down"):
        private(a.data, 0o700, stat.S_ISDIR)
        private(a.data / "state.json", 0o600, stat.S_ISREG)
        profile = private(a.profile, 0o600, stat.S_ISREG)
        if a.policy:
            private(a.policy, 0o600, stat.S_ISREG)
            verify_outcome_source(a, profile)


def run(argv, doc=None, *, capture=False):
    p = subprocess.run(argv, input=doc, text=True, capture_output=capture, env=ENV, check=True, timeout=75)
    return p.stdout if capture else ""


def holder(name):
    rows = json.loads(run((*DOCKER, "inspect", "--type", "container", name), capture=True))
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        raise ValueError("isolated holder not recognized")
    row = rows[0]
    state, host, net = (row.get(k) for k in ("State", "HostConfig", "NetworkSettings"))
    if not all(isinstance(x, dict) for x in (state, host, net)) or not re.fullmatch(r"[a-f0-9]{64}", row.get("Id", "")):
        raise ValueError("isolated holder identity invalid")
    if (state.get("Running") is not True or host.get("NetworkMode") != "none" or host.get("Privileged") is not False
            or host.get("PortBindings") or net.get("Ports") or set(net.get("Networks") or {}) != {"none"}):
        raise ValueError("namespace must be an unprivileged, running network-none container with no published ports")
    return row["Id"]


def custody_id(root):
    return hashlib.sha256(str(root).encode("utf-8")).hexdigest()


def verify_project(a):
    ids = run((*DOCKER, "ps", "--all", "--quiet", "--no-trunc", "--filter",
               "label=com.docker.compose.project="+a.project), capture=True).split()
    if len(ids) > 4 or any(not re.fullmatch(r"[a-f0-9]{64}", cid) for cid in ids):
        raise ValueError("existing Compose project could not be verified")
    if not ids:
        return
    rows = json.loads(run((*DOCKER, "inspect", "--type", "container", *ids), capture=True))
    if not isinstance(rows, list) or len(rows) != len(ids):
        raise ValueError("existing Compose project could not be verified")
    for r in rows:
        labels = r.get("Config", {}).get("Labels") or {}
        if labels.get("com.docker.compose.service") != "happy" or labels.get("io.happy.acme.custody") != custody_id(a.root):
            raise ValueError("project name already belongs to a different deployment")


def payload(a, ns):
    if a.action == "outcome":
        cmd = ["acme-renewal-outcome", "--policy", str(a.policy)]
        network_mode = "none"
    else:
        cmd = ["--data="+str(a.data), "--listen="+a.listen, "--frontend-acme-profile="+str(a.profile)]
        network_mode = "container:"+ns
    root = str(a.root)
    return {"services": {"happy": {
        "image": a.image, "pull_policy": "never", "entrypoint": ["/usr/local/bin/happy"], "command": cmd,
        "user": "10001:10001", "init": True, "read_only": True, "restart": "no", "pids_limit": 128,
        "mem_limit": "256m", "stop_grace_period": "8s", "healthcheck": {"disable": True},
        "network_mode": network_mode, "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"],
        "tmpfs": ["/tmp:rw,noexec,nosuid,nodev,size=32m,mode=1777"],
        "labels": {"io.happy.acme.custody": custody_id(a.root)},
        "volumes": [{"type":"bind", "source":root, "target":root, "read_only":a.action == "outcome", "bind":{"create_host_path":False}}],
    }}}


def main(argv=None):
    a = args(argv)
    version = run((*DOCKER, "version", "--format", "{{.Server.Version}}"), capture=True).strip()
    if not re.match(r"^[0-9]+\.",version) or int(version.split(".",1)[0]) < 28:
        raise ValueError("Linux Docker Engine 28 or newer required")
    verify_custody(a)
    ns = holder(a.namespace) if a.action in ("check","up") else a.namespace
    verify_project(a)
    cmd = (*DOCKER, "compose", "--env-file", "/dev/null", "-p", a.project, "-f", "-")
    opts = {"check":("config","--quiet"), "up":("up","--no-build","-d"), "ps":("ps","--all"),
            "down":("down","--timeout","8"), "outcome":("run","--rm","--no-deps","-T","happy")}[a.action]
    run((*cmd,*opts), json.dumps(payload(a, ns)))
    if a.action == "check":
        print("Private ACME Compose configuration verified; no order initiated.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        print(f"ACME private Compose: {exc}", file=sys.stderr)
        sys.exit(1)
