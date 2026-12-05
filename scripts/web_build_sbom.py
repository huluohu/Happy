#!/usr/bin/env python3
"""Inventory the actual installed frontend build tree, not emitted browser code."""
import copy
import hashlib
import json
import pathlib
import subprocess
import sys
from urllib.parse import quote

PINNED_NPM = "11.19.1"
REQUIRED_ROOTS = {"vue", "@xterm/xterm"}
SCOPE = "happy:sbom:scope"
LOCK = "happy:sbom:package-lock-sha256"
SCOPE_VALUE = "installed-frontend-build-dependencies"
MAX_BYTES = 16 << 20


def require(predicate, message):
    if not predicate:
        raise ValueError(message)


def read_json(raw):
    require(len(raw) <= MAX_BYTES, "Frontend SBOM or metadata too large")

    def exact(pairs):
        out = {}
        for key, value in pairs:
            require(key not in out, "Duplicate frontend SBOM or metadata key")
            out[key] = value
        return out

    def no_constant(value):
        raise ValueError("Non-JSON frontend numeric constant: " + value)

    return json.loads(raw, object_pairs_hook=exact, parse_constant=no_constant)


def purl(name, version):
    return "pkg:npm/" + quote(name, safe="/") + "@" + quote(version, safe="")


def locked_project(lock_bytes):
    lock = read_json(lock_bytes)
    require(lock.get("lockfileVersion") == 3, "Frontend build needs its pinned npm lock")
    packages = lock["packages"]
    root = packages[""]
    declared = root["dependencies"]
    require(REQUIRED_ROOTS <= set(declared), "Missing required Vue or xterm root in npm lock")
    direct = {
        name: packages["node_modules/" + name]["version"]
        for name in set(declared) | set(root["devDependencies"])
    }
    return root, direct


def validate(bom, lock_bytes, scoped=True):
    root, direct = locked_project(lock_bytes)
    root_ref = root["name"] + "@" + root["version"]
    require(
        bom.get("bomFormat") == "CycloneDX" and bom.get("specVersion") == "1.5"
        and type(bom.get("version")) is int and bom["version"] == 1,
        "Unexpected frontend CycloneDX schema",
    )
    metadata = bom["metadata"]
    require(
        {"vendor": "npm", "name": "cli", "version": PINNED_NPM} in metadata["tools"],
        "Unexpected frontend SBOM npm tool version",
    )
    require(metadata.get("lifecycles") == [{"phase": "build"}],
            "Missing canonical npm build-dependency lifecycle")
    project = metadata["component"]
    require(
        project.get("bom-ref") == root_ref
        and project.get("version") == root["version"]
        and project.get("purl") == purl(root["name"], root["version"]),
        "Frontend SBOM root identity differs from npm lock",
    )
    components = bom["components"]
    refs = [row["bom-ref"] for row in components]
    require(
        all(isinstance(ref, str) and ref for ref in refs)
        and root_ref not in refs and len(refs) == len(set(refs)),
        "Missing or duplicate frontend SBOM component reference",
    )
    expected_refs = set(refs) | {root_ref}
    graph = {}
    for node in bom["dependencies"]:
        ref, edges = node.get("ref"), node.get("dependsOn")
        require(
            isinstance(ref, str) and ref in expected_refs and ref not in graph
            and isinstance(edges, list)
            and all(isinstance(edge, str) and edge in expected_refs for edge in edges)
            and len(set(edges)) == len(edges),
            "Invalid frontend SBOM dependency reference",
        )
        graph[ref] = set(edges)
    require(set(graph) == expected_refs and graph[root_ref] <= set(refs),
            "Missing frontend SBOM dependency node")
    # This checks internal references, not completeness of the reported tree.
    direct_edges = graph[root_ref]
    for name, version in direct.items():
        root_component = [c for c in components
                          if c.get("name") == name and c.get("bom-ref") in direct_edges]
        require(
            len(root_component) == 1
            and root_component[0].get("version") == version
            and root_component[0].get("purl") == purl(name, version),
            "Missing or inconsistent pinned frontend build component: " + name,
        )
    if scoped:
        properties = metadata.get("properties", [])
        expected = {SCOPE: SCOPE_VALUE, LOCK: hashlib.sha256(lock_bytes).hexdigest()}
        for name, value in expected.items():
            require(
                [p.get("value") for p in properties if p.get("name") == name] == [value],
                "Missing or incompatible frontend SBOM scope/lock binding",
            )
        require("timestamp" not in metadata and "serialNumber" not in bom,
                "Frontend SBOM has per-generation timestamp or nonce")


def normalized(bom, lock_bytes):
    validate(bom, lock_bytes, scoped=False)
    bom = copy.deepcopy(bom)
    bom.pop("serialNumber", None)
    bom["metadata"].pop("timestamp", None)
    properties = bom["metadata"].setdefault("properties", [])
    require(not any(p.get("name") in (SCOPE, LOCK) for p in properties),
            "Generated frontend SBOM already claims Happy inventory scope")
    properties.extend([
        {"name": SCOPE, "value": SCOPE_VALUE},
        {"name": LOCK, "value": hashlib.sha256(lock_bytes).hexdigest()},
    ])
    validate(bom, lock_bytes)
    return bom


def render(bom):
    return json.dumps(bom, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n"


def checked_install(web, lock_bytes):
    root, direct = locked_project(lock_bytes)
    package = read_json((web / "package.json").read_bytes())
    require(all(package.get(key) == root.get(key)
                for key in ("name", "version", "dependencies", "devDependencies")),
            "Frontend package and lock disagree")
    installed = web / "node_modules"
    require(installed.is_dir() and not installed.is_symlink(),
            "No normal installed frontend build tree")
    for name, version in direct.items():
        manifest = installed / name / "package.json"
        require(manifest.is_file() and manifest.resolve() == manifest,
                "Missing normal installed pinned frontend package: " + name)
        row = read_json(manifest.read_bytes())
        require(row.get("name") == name and row.get("version") == version,
                "Installed frontend package differs from lock: " + name)


def generate(web):
    web = web.resolve()
    lock = (web / "package-lock.json").read_bytes()
    checked_install(web, lock)
    # Do not synthesize package records from the lock or a pruned tree.
    raw = subprocess.check_output([
        "npm", "sbom", "--offline", "--package-lock-only=false",
        "--sbom-format", "cyclonedx",
        "--include=prod", "--include=dev", "--include=optional", "--include=peer",
    ], cwd=web)
    require((web / "package-lock.json").read_bytes() == lock,
            "Frontend lock changed during npm inventory")
    checked_install(web, lock)
    return render(normalized(read_json(raw), lock))


if __name__ == "__main__":
    try:
        sys.stdout.write(generate(pathlib.Path(__file__).resolve().parent.parent / "web"))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.CalledProcessError) as error:
        sys.exit("Frontend build-dependency SBOM unavailable: " + str(error))
