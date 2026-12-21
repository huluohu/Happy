#!/usr/bin/env python3
"""Plan an additive OpenWrt attachment without rewriting public Linux files."""
import hashlib
import json
from pathlib import Path
import re
import runpy

HERE = Path(__file__).resolve().parent
linux = runpy.run_path(str(HERE / "publish-linux-first.py"))
contract = runpy.run_path(str(HERE.parent / "packaging/native/openwrt-procd/feed-client-contract.py"))
VERSION = linux["VERSION"]
DOWNLOAD_BASE = linux["DOWNLOAD_BASE"]
RELEASE_ID = 490786332
require = linux["require"]
native_sizes = {
    f"happy-native-{VERSION}-linux-amd64.tar.gz": 23031324,
    f"happy-native-{VERSION}-linux-arm64.tar.gz": 21314490,
    f"happy-{VERSION}-linux-amd64.tar.gz": 17979019,
    f"happy-{VERSION}-linux-arm64.tar.gz": 16612346,
}
LINUX = {n: (native_sizes[n], "sha256:"+pin) for n, pin in linux["PINS"].items()}
LINUX.update({
    "release.json": (701, "sha256:a8a15c21f8440fe8b837fb146afeb2e70049e1790e8d5afd0daaa644b05a01c9"),
    "SHA256SUMS.release": (485, "sha256:e9c834b9d21410479032e444d09aafc0d711433df1cc969c855bd40eacb8f02c"),
})
OPENWRT = ({contract["package_name"](VERSION, label, kind)
            for label in contract["ARCH"].values() for kind in ("apk", "ipk")}
           | set(contract["PUBLIC_ASSETS"].values()) | {"openwrt.json"})


def staged_downloads(root, verified_feed):
    """Bind read-only download bytes to an already verified signer feed bundle."""
    require(root.resolve(strict=True) == root and {p.name for p in root.iterdir()} == OPENWRT,
            "Unexpected OpenWrt download directory")
    read = contract["read_input"]
    raw = read(root/"openwrt.json", 32768)
    require(raw == verified_feed.get("openwrt.json"), "OpenWrt download receipt differs from verified feed")

    def unique(items):
        record = dict(items)
        require(len(record) == len(items), "Duplicate OpenWrt manifest key")
        return record

    document = json.loads(raw, object_pairs_hook=unique)
    require(type(document) is dict
            and set(document) == {"version", "sourceCommit", "sourceTree", "signed", "products", "files"}
            and (document["version"], document["sourceCommit"], document["sourceTree"]) ==
                (VERSION, linux["SOURCE"], linux["SOURCE_TREE"])
            and document["signed"] is True and type(document["files"]) is dict
            and set(document["files"]) == OPENWRT-{"openwrt.json"}
            and type(document["products"]) is dict and set(document["products"]) == set(contract["ARCH"])
            and all(isinstance(v, str) and re.fullmatch("[a-f0-9]{64}",v) for v in document["products"].values()),
            "OpenWrt manifest is not the original signed product cohort")
    pins = {"openwrt.json": (len(raw), "sha256:"+hashlib.sha256(raw).hexdigest())}
    packages = {n for n in OPENWRT if n.endswith((".apk",".ipk"))}
    feed_packages = {}
    for name, data in verified_feed.items():
        if name.endswith((".apk",".ipk")):
            name = Path(name).name
            require(name not in feed_packages, "Duplicate package in verified OpenWrt feed")
            feed_packages[name] = data
    require(set(feed_packages) == packages, "Incomplete verified OpenWrt feed package set")
    for name in sorted(document["files"]):
        data = read(root/name, (64 << 20) if name in packages else 65536)
        pin = hashlib.sha256(data).hexdigest()
        require(pin == document["files"][name] and
                (name not in packages or data == feed_packages[name]),
                "OpenWrt download differs from verified feed: "+name)
        pins[name] = (len(data), "sha256:"+pin)
    return pins


def plan_append(row, incoming):
    """Take an independently verified eight-member signed cohort; return missing names only."""
    require(type(row) is dict and row.get("id") == RELEASE_ID and row.get("tag_name") == VERSION
            and all(row.get(flag) is False for flag in ("draft", "prerelease", "immutable")),
            "Wrong or immutable public Linux release")
    require(type(incoming) is dict and set(incoming) == OPENWRT and all(
                type(v) is tuple and len(v) == 2 and type(v[0]) is int and 0 < v[0] <= (64 << 20)
                and isinstance(v[1], str) and re.fullmatch("sha256:[0-9a-f]{64}", v[1])
                for v in incoming.values()), "Incomplete verified OpenWrt downloads")
    rows = row.get("assets")
    require(type(rows) is list and len(LINUX) <= len(rows) <= len(LINUX)+len(OPENWRT),
            "Invalid published asset roster")
    expected = LINUX | incoming
    seen = set()
    for item in rows:
        require(type(item) is dict and isinstance(item.get("name"), str), "Invalid existing asset")
        name = item["name"]
        require(name not in seen and name in expected and item.get("state") == "uploaded"
                and item.get("browser_download_url") == DOWNLOAD_BASE+name
                and type(item.get("size")) is int and (item["size"], item.get("digest")) == expected[name],
                "Existing release asset differs; no upload allowed")
        seen.add(name)
    require(LINUX.keys() <= seen, "Existing Linux download missing")
    return sorted(OPENWRT-seen)
