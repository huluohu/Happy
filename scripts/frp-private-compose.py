#!/usr/bin/env python3
"""Opt-in Linux private STCP deployment. Renders one role; never changes the firewall."""
import argparse
import ipaddress
import json
import os
import re
import shlex
import subprocess
import sys

PORT, TARGET, VISITOR = 17441, 17443, 17444
BRIDGE = ipaddress.IPv4Network("172.29.89.0/24")
RELAY = "172.29.89.11"
CHAIN = "HAPPY_FRP_PRIVATE"
DOCKER = ("/usr/bin/docker", "--host", "unix:///var/run/docker.sock")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def ip(value):
    try:
        addr = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as exc:
        raise ValueError("expected a canonical private IPv4 address") from exc
    if str(addr) != value or not any(addr in network for network in PRIVATE) or addr in BRIDGE:
        raise ValueError("expected a private IPv4 address outside the relay bridge")
    return value


def absolute(value):
    if not re.fullmatch(r"/[A-Za-z0-9_./-]{1,2047}", value) or value.startswith("//") or os.path.normpath(value) != value:
        raise ValueError("provide a normalized absolute path without shell characters")
    return value


def args(argv):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("action", choices=("render", "firewall", "check", "up", "down", "ps"))
    p.add_argument("--role", required=True, choices=("relay", "connector", "visitor"))
    p.add_argument("--relay-ip", required=True)
    p.add_argument("--image", required=True, help="local pinned Happy image ID: sha256:…")
    p.add_argument("--binary", required=True)
    p.add_argument("--sha256", required=True, help="pinned FRP binary digest")
    p.add_argument("--credentials", required=True)
    p.add_argument("--interface")
    p.add_argument("--connector-ip")
    p.add_argument("--visitor-ip")
    a = p.parse_args(argv)
    ip(a.relay_ip)
    absolute(a.binary)
    absolute(a.credentials)
    if a.binary == a.credentials or not re.fullmatch(r"sha256:[a-f0-9]{64}", a.image) or not re.fullmatch(r"[a-f0-9]{64}", a.sha256):
        raise ValueError("provide distinct paths and exact SHA-256 pins")
    if a.role == "relay":
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,14}", a.interface or "") or a.interface == "lo":
            raise ValueError("relay requires an explicit private interface")
        if len({a.relay_ip, ip(a.connector_ip), ip(a.visitor_ip)}) != 3:
            raise ValueError("relay, connector and visitor need distinct private addresses")
    elif any(x is not None for x in (a.interface, a.connector_ip, a.visitor_ip)) or a.action == "firewall":
        raise ValueError("firewall and source pins are relay-only")
    return a


def compose(a):
    def bind(source, target):
        return {"type": "bind", "source": source, "target": target, "read_only": True, "bind": {"create_host_path": False}}
    relay = a.role == "relay"
    peer = {
        "image": a.image, "pull_policy": "never", "entrypoint": ["/usr/local/bin/happy"],
        "init": True, "user": "10001:10001", "read_only": True, "restart": "no",
        "cap_drop": ["ALL"], "security_opt": ["no-new-privileges:true"], "pids_limit": 96, "mem_limit": "192m",
        "healthcheck": {"disable": True}, "stop_grace_period": "8s",
        "environment": {"TMPDIR": "/run/happy-frp-runtime"},
        "tmpfs": ["/run/happy-frp-runtime:rw,exec,nosuid,nodev,size=64m,mode=0700,uid=10001,gid=10001"],
        "command": ["frp-peer", f"--role={a.role}", "--mode=stcp", "--binary=/run/happy-frp-binary",
                    f"--sha256={a.sha256}", "--credentials=/run/happy-frp-credentials",
                    f"--control-ip={RELAY if relay else a.relay_ip}", f"--control-port={PORT}"],
        "volumes": [bind(a.binary, "/run/happy-frp-binary"), bind(a.credentials, "/run/happy-frp-credentials")],
    }
    doc = {"services": {"peer": peer}}
    if relay:
        peer["ports"] = [{"target": PORT, "published": str(PORT), "host_ip": a.relay_ip, "protocol": "tcp"}]
        peer["networks"] = {"wire": {"ipv4_address": RELAY}}
        doc["networks"] = {"wire": {"driver": "bridge", "ipam": {"config": [{"subnet": str(BRIDGE)}]}}}
    else:
        label, port = ("target", TARGET) if a.role == "connector" else ("visitor", VISITOR)
        peer["command"].append(f"--{label}-port={port}")
    return doc


def firewall(a):
    jump = ["-d", RELAY, "-p", "tcp", "-m", "tcp", "--dport", str(PORT), "-j", CHAIN]
    allow = [["-s", peer, "-i", a.interface, "-m", "conntrack", "--ctorigdst", a.relay_ip,
              "--ctorigdstport", str(PORT), "-j", "RETURN"] for peer in (a.connector_ip, a.visitor_ip)]
    return jump, [*allow, ["-j", "DROP"]]


def shell(argv, *, payload=None, capture=False):
    r = subprocess.run(argv, input=payload, text=True, capture_output=capture, env=ENV, timeout=90, check=True)
    return r.stdout if capture else ""


def output_rules(chain):
    raw = shell(("/usr/sbin/iptables", "-w", "5", "-S", chain), capture=True)
    rules = []
    for line in raw.splitlines():
        words = shlex.split(line)
        if tuple(words[:2]) == ("-A", chain):
            rules.append([word[:-3] if word.endswith("/32") else word for word in words[2:]])
    return rules


def verify_firewall(a):
    data = json.loads(shell(("/usr/sbin/ip", "-j", "-4", "address", "show", "dev", a.interface), capture=True))
    if len(data) != 1 or data[0].get("ifname") != a.interface or "UP" not in data[0].get("flags", []) or not any(
        row.get("local") == a.relay_ip and row.get("family") == "inet" for row in data[0].get("addr_info", [])
    ):
        raise ValueError("relay IPv4 is not assigned to the declared active interface")
    expected_jump, expected_guard = firewall(a)
    if output_rules("FORWARD")[:1] != [["-j", "DOCKER-USER"]] or output_rules("DOCKER-USER")[:1] != [
        expected_jump
    ] or output_rules(CHAIN) != expected_guard:
        raise ValueError("relay firewall not in the required order; no container started")


def main(argv=None):
    a = args(argv)
    doc = json.dumps(compose(a), indent=2) + "\n"
    if a.action == "render":
        print(doc, end="")
    elif a.action == "firewall":
        jump, guard = firewall(a)
        for rule in [["-N", CHAIN], *[["-A", CHAIN, *r] for r in guard], ["-I", "DOCKER-USER", "1", *jump]]:
            print(shlex.join(["/usr/sbin/iptables", "-w", "5", *rule]))
    else:
        version = shell((*DOCKER, "version", "--format", "{{.Server.Version}}"), capture=True).strip()
        if not re.match(r"^[0-9]+\.", version) or int(version.split(".", 1)[0]) < 28:
            raise ValueError("this deployment requires Linux Docker Engine 28 or newer")
        command = *DOCKER, "compose", "--env-file", "/dev/null", "--project-name", f"happy-frp-{a.role}", "-f", "-"
        if a.role == "relay" and a.action in ("check", "up"):
            verify_firewall(a)
        suffix = {"up": ("up", "--no-build", "-d"), "check": ("config", "--quiet"),
                  "down": ("down",), "ps": ("ps", "--all")}[a.action]
        shell((*command, *suffix), payload=doc)
        if a.action == "check":
            print(f"Private FRP configuration verified: {a.role}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"FRP private Compose: {error}", file=sys.stderr)
        sys.exit(1)
