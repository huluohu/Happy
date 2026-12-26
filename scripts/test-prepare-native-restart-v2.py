"""Exercise single-target wiring, not a Go build, installation or release."""
import json
from pathlib import Path
import runpy
import struct
import tempfile
import unittest
from unittest.mock import patch

entry = runpy.run_path(str(Path(__file__).with_name("prepare-native-restart-v2.py")))
build = entry["build"]
prepare = entry["prepare"]
commit = "c" * 40


class SingleTarget(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.compiled = []
        self.fault = ""
        for path in ("scripts/happy-mcp-read-check.py", "scripts/"+build.STORAGE_CHECKER,
                     "scripts/"+build.LEAF_CHECKER, "scripts/"+build.POLICY_IMPORTER, *entry["DOCS"], *build.OPERATOR_GUIDES, *build.NATIVE_OFFLINE_HELP,
                     build.ADAPTER + "/internal/native/assets/happy.service.in",
                     "web/public/brand/licenses/font.txt", "web/node_modules/vue/LICENSE",
                     "web/public/licenses/ip2region-MIT.md", "docs/reference/licenses/go-x-a-LICENSE.md"):
            file = self.root / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(path)
        (self.root / ".go-version").write_text("1.27.4")
        (self.root / ".node-version").write_text("24.22.2")
        notices = self.root / build.RUNTIME_NOTICE_ROOT
        license_name = "sample@v1.0.0/LICENSE"
        (notices / license_name).parent.mkdir(parents=True)
        (notices / license_name).write_text("sample")
        inventory = dict(qualification="fixture", modules={"sample": dict(
            version="v1.0.0", source="fixture", files={license_name: build.digest(notices / license_name)})})
        (notices / "inventory.json").write_bytes(build.json_bytes(inventory))
        for mock in (patch.object(build, "ROOT", self.root),
                     patch.object(build, "metadata_output", self.metadata),
                     patch.object(build.subprocess, "run", self.run_tool),
                     patch.object(entry["web_sbom"], "generate", return_value="{}")):
            mock.start()
            self.addCleanup(mock.stop)

    def metadata(self, cmd, **kwargs):
        if cmd[0] == "git":
            if cmd[2] == "--no-replace-objects":
                if cmd[3] == "rev-parse":
                    return ("b" * 40 + "\n").encode()
                raw = (self.root / cmd[-1].split(":", 1)[1]).read_bytes()
                return str(len(raw)).encode() + b"\n" if cmd[3:5] == ["cat-file", "-s"] else raw
            return {"status": " M docs/foo" if self.fault == "dirty" else "",
                    "rev-parse": ("b" * 40 if cmd[-1] == "HEAD^{tree}" else
                                  "a" * 40 if self.fault == "drift" and self.compiled else commit),
                    "show": "1"}[cmd[2]]
        if cmd[0] == "node":
            return "v24.22.2"
        self.assertEqual(cmd[2:4], ["version", "-m"])
        helper = Path(cmd[-1]).name.startswith("happy-native-")
        kind = "helper" if helper and self.fault != "role" else "product"
        flags = build.target_environment("linux", self.compiled[-1])
        flags.update({"vcs": "git", "vcs.modified": "false",
                      "vcs.revision": "a" * 40 if self.fault == "old" else commit})
        return (cmd[-1] + ": go1.27.4\n\tpath\t" + build.PROGRAM_PATHS[kind] +
                "\n\tdep\tsample\tv1.0.0" +
                "".join("\n\tbuild\t" + k + "=" + v for k, v in flags.items()))

    def run_tool(self, cmd, **kw):
        if cmd == ["npm", "run", "build"]:
            # The top is whichever frontend the script is building: the web's
            # entries sit at the root, the console's under its own /app/ base.
            top = Path(kw["cwd"])
            dist = top / "dist"
            dist.mkdir(parents=True)
            (dist / "assets").mkdir()
            (dist / "assets/main.js").write_text("export {}")
            (dist / "assets/main.css").write_text("body{}")
            base = "" if top.name == "web" else "/app"
            (dist / "index.html").write_text('<div id="app"></div>'
                                             f'<script type="module" src="{base}/assets/main.js"></script>'
                                             f'<link rel="stylesheet" href="{base}/assets/main.css">')
        elif cmd[2] == "build":
            arch = kw["env"]["GOARCH"]
            self.compiled.append(arch)
            data = bytearray(64)
            data[:6] = b"\x7fELF\x02\x01"
            struct.pack_into("<H", data, 18, 0 if self.fault == "machine" else
                             62 if arch == "amd64" else 183)
            Path(cmd[cmd.index("-o") + 1]).write_bytes(data + cmd[-1].encode())
        else:
            self.assertEqual(cmd[2:4], ["run", "scripts/sbom.go"])
            kw["stdout"].write(b"{}")

    def check_arch(self, arch):
        result = prepare("v1", arch, commit)
        self.assertEqual(self.compiled, [arch, arch])
        self.assertEqual(result["architecture"], arch)
        self.assertNotIn(str(self.root), json.dumps(result))
        packages = self.root / "bin/packages"
        self.assertFalse(any(packages.glob("SHA256SUMS*")))
        self.assertFalse(any(packages.glob("*.tar.gz")))
        evidence = build.evidence_dir(self.root, "v1")
        self.assertEqual(sorted(p.name for p in evidence.iterdir()),
                         [arch + "-" + kind + ".json" for kind in ("console", "helper", "inventory", "product")])
        inventory = build.closed_json(evidence / (arch + "-inventory.json"))
        checker, = (f for f in inventory["payloadFiles"] if f["path"] == "happy-mcp-read-check.py")
        self.assertEqual(checker["mode"], 0o644)
        self.assertEqual(checker["sha256"], build.digest(self.root / "scripts/happy-mcp-read-check.py"))
        for kind in ("product", "helper"):
            self.assertEqual(result[kind + "SHA256"], inventory[kind]["sha256"])

        def bundle(path, source, output, *, restart_v2):
            self.assertTrue(restart_v2)
            self.assertEqual(json.loads(path.read_bytes()),
                             dict(inventory, format="happy-native-restart-inventory-v2"))
            output.write_bytes(b"controlled assembly")
        with patch.object(build, "build_bundle", bundle), patch("builtins.print"):
            build.restart_bundle_v2(["v1", arch])
        self.assertEqual([p.name for p in packages.glob("*.tar.gz")],
                         ["happy-native-restart-v2-v1-linux-" + arch + ".tar.gz"])

    def test_amd64(self):
        self.check_arch("amd64")

    def test_arm64(self):
        self.check_arch("arm64")

    def test_refuse_before_build(self):
        for args in (("v1", "both", commit), ("v1", "amd64", "a" * 40), ("../v", "amd64", commit)):
            with self.assertRaises(ValueError):
                prepare(*args)
        self.fault = "dirty"
        with self.assertRaises(ValueError):
            prepare("v1", "amd64", commit)
        self.fault = ""
        (self.root / "bin").mkdir()
        (self.root / "bin/packages").symlink_to(self.root / "missing")
        with self.assertRaises(ValueError):
            prepare("v1", "amd64", commit)
        self.assertEqual(self.compiled, [])

    def reject(self, fault, reason):
        self.fault = fault
        with self.assertRaisesRegex(ValueError, reason):
            prepare("v1", "amd64", commit)
        self.assertFalse((build.evidence_dir(self.root, "v1") / "amd64-inventory.json").exists())

    def test_source_changed(self):
        self.reject("drift", "Source changed")

    def test_wrong_machine(self):
        self.reject("machine", "ELF machine")

    def test_other_revision(self):
        self.reject("old", "provenance")

    def test_product_as_helper(self):
        self.reject("role", "role")


if __name__ == "__main__":
    unittest.main()
