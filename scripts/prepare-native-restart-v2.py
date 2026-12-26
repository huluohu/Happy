#!/usr/bin/env python3
"""Prepare one clean Linux fresh-only ABI2 input set. Does not package, install or start it."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def sibling(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


build = sibling("native-packages")
web_sbom = sibling("web_build_sbom")
DOCS = ("README.md", "THIRD_PARTY_NOTICES.md", "docs/rollback.md",
        "docs/local-identity.md", "docs/password-policy.md")


def copy_file(src, dst):
    build.require(src.is_file() and src.resolve() == src, "Missing regular operator input")
    with src.open("rb") as reader, dst.open("xb") as writer:
        shutil.copyfileobj(reader, writer)


def payload(root, package, frontend):
    (package / "docs").mkdir()
    for name in DOCS:
        copy_file(root / name, package / name)
    build.copy_operator_guides(package)
    licenses = package / "licenses"
    licenses.mkdir()
    for directory, pattern in (("web/public/brand/licenses", "*"),
                               ("docs/reference/licenses", "go-x-*-LICENSE.md")):
        files = sorted((root / directory).glob(pattern))
        build.require(files, "Missing runtime license files")
        for file in files:
            copy_file(file, licenses / file.name)
    copy_file(root / "web/node_modules/vue/LICENSE", licenses / "Vue-MIT.txt")
    copy_file(root / "web/public/licenses/ip2region-MIT.md", licenses / "ip2region-MIT.md")
    with (package / "core.cdx.json").open("xb") as stream:
        subprocess.run(["sh", "scripts/go.sh", "run", "scripts/sbom.go", str(package / "happy")],
                       cwd=root, stdout=stream, check=True)
    (package / "web.cdx.json").write_text(frontend, encoding="utf-8")


def prepare(version, arch, commit):
    build.package_request([version])
    build.require(arch in ("amd64", "arm64"), "Expected exactly one Linux architecture")
    root = build.ROOT
    source = build.source_identity()
    build.require(source["sourceCommit"] == commit, "Expected the reviewed clean commit")
    web = root / "web"
    console = root / "console"
    packages, helpers = root / "bin/packages", root / "bin/native-helper"
    # Keep single-target records out of any prior full release checkout.
    for path in (packages, helpers, web / "dist", console / "dist"):
        build.require(not path.is_symlink() and not path.exists() and path.resolve() == path,
                      "Use a fresh, separate build checkout")
    node = build.metadata_output(["node", "--version"], cwd=web, text=True).strip()
    build.require(node == "v" + (root / ".node-version").read_text().strip(), "Wrong Node version")
    frontend = web_sbom.generate(web)
    packages.mkdir(parents=True)
    helpers.mkdir()
    subprocess.run(["npm", "run", "build"], cwd=web, stdout=subprocess.DEVNULL, check=True)
    index = web / "dist/index.html"
    build.require(index.is_file() and index.resolve() == index and index.stat().st_size > 0,
                  "Missing fresh production interface")
    # The product binary embeds the console too; its locked build must be
    # as fresh as the web's before either record can bind it.
    subprocess.run(["npm", "run", "build"], cwd=console, stdout=subprocess.DEVNULL, check=True)
    entry = console / "dist/index.html"
    build.require(entry.is_file() and entry.resolve() == entry and entry.stat().st_size > 0,
                  "Missing fresh console build")
    package = packages / f"happy-{version}-linux-{arch}"
    package.mkdir()
    helper = helpers / f"happy-native-{version}-linux-{arch}"
    for kind, target in (("product", package / "happy"), ("helper", helper)):
        build.require(build.source_identity() == source, "Source changed before build")
        build.require(build.build_program(target, "linux", arch, kind, version) == source,
                      "Source changed during build")
    payload(root, package, frontend)
    # Uses both verified_program checks and all original template/license gates.
    inventory = build.inventory(root, version, arch, source)
    build.require(inventory["format"] == "happy-native-inventory-v1" and
                  inventory["predecessors"] == [] and inventory["compatibilityFiles"] == [] and
                  inventory["product"]["sha256"] != inventory["helper"]["sha256"],
                  "Expected distinct fresh-only inputs")
    evidence = build.evidence_dir(root, version)
    with tempfile.TemporaryDirectory(dir=evidence) as stage:
        record = Path(stage) / "inventory.json"
        record.write_bytes(build.json_bytes(inventory))
        build.require(build.source_identity() == source, "Source changed during preparation")
        build.publish_native_bundle(record, evidence / (arch + "-inventory.json"))
    return dict(status="restart-v2-inputs-only", architecture=arch, version=version,
                source=commit, tree=source["sourceTree"], productSHA256=inventory["product"]["sha256"],
                helperSHA256=inventory["helper"]["sha256"], runtimeVerified=False, release=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("version")
    parser.add_argument("architecture", choices=("amd64", "arm64"))
    parser.add_argument("--source", required=True, action="append", help="reviewed full Git commit SHA")
    args = parser.parse_args()
    if len(args.source) != 1:
        parser.error("repeated --source")
    build.PRIVATE_METADATA = True
    try:
        print(json.dumps(prepare(args.version, args.architecture, args.source[0]), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError):
        parser.exit(1, "Preparation refused: check source, toolchain, fresh outputs and build evidence\n")
