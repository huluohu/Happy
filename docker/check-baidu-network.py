"""Check Happy's Baidu Compose subnet wiring in already rendered JSON on stdin."""
import ipaddress
import json
import re
import sys


LIMIT = 1024 * 1024
PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def reject(_):
    raise ValueError


def subnet(raw):
    if not isinstance(raw, str) or len(raw) > 18:
        raise ValueError
    net = ipaddress.IPv4Network(raw, strict=True)
    if str(net) != raw or not any(net.subnet_of(zone) for zone in PRIVATE):
        raise ValueError
    return net


def requested(args):
    # Accept only the three shipped list-form commands. A positional argument,
    # duplicate switch, or '--' could otherwise make an apparent flag inert.
    if not isinstance(args, list) or len(args) not in (18, 20, 21):
        raise ValueError
    if not all(isinstance(arg, str) for arg in args):
        raise ValueError
    flags = ["-data", "-listen", "-container-bind", "-container-management-network",
             "-password-policy", "-management-origin", "-management-tls-input",
             "-baidu-profile", "-baidu-compose-relay"]
    if args[:18:2] != flags or any(not v or v.startswith("-") for v in args[1:18:2]):
        raise ValueError
    if args[15] != "/run/happy-cloud/baidu.json" or args[17] != "/run/happy-baidu-callback":
        raise ValueError
    if len(args) > 18 and (args[18] != "-baidu-compose-manual-pin" or
                           not re.fullmatch(r"[0-9a-f]{64}", args[19])):
        raise ValueError
    if len(args) == 21 and args[20] != "-baidu-compose-sync":
        raise ValueError
    return subnet(args[7])


def check(doc):
    service = doc["services"]["happy"]
    wanted = requested(service["command"])
    links = service["networks"]
    if "network_mode" in service or not isinstance(links, dict) or len(links) != 1:
        raise ValueError
    name, attachment = next(iter(links.items()))
    if name not in ("default", "happy_storage_management") or attachment not in (None, {}):
        raise ValueError
    network = doc["networks"][name]
    if not isinstance(network, dict) or network.get("external") or network.get("driver", "bridge") != "bridge":
        raise ValueError
    pools = network["ipam"]["config"]
    if not isinstance(pools, list) or len(pools) != 1:
        raise ValueError
    return wanted == subnet(pools[0]["subnet"])


def main():
    try:
        if len(sys.argv) != 1 or sys.stdin.isatty():
            raise ValueError
        raw = sys.stdin.buffer.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError
        matches = check(json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject))
    except (KeyError, TypeError, ValueError, RecursionError, OSError):
        print("baidu_management_config_invalid")
        return 2
    if not matches:
        print("baidu_management_subnet_mismatch")
        return 1
    print("baidu_management_subnet_matches")
    return 0


if __name__ == "__main__":
    sys.exit(main())
