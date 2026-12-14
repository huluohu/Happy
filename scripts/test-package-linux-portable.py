"""Small offline fixtures only; no product compilation or execution."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys
import shutil
import subprocess
import tarfile
import time
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
tool = runpy.run_path(str(HERE/"package-linux-portable.py"))
fixture = runpy.run_path(str(HERE/"test-native-packages.py"))


class Portable(unittest.TestCase):
    def test_cli_end_to_end(self):
        # Real Git source, inventory, ELF-header and archive readers. Only the
        # external Go/npm tools and their tiny product are synthetic fixtures.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root, out = base/"repo", base/"out"
            root.mkdir()
            out.mkdir(mode=0o700)
            env = dict(PATH=str(base)+":/usr/bin:/bin", HOME=str(base), GIT_CONFIG_NOSYSTEM="1")

            def write(name, data):
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data if isinstance(data,bytes) else data.encode())
                return path

            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, env=env, text=True).strip()

            for name in ("native-packages.py", "verify-packages.py", "web_build_sbom.py", "go.sh",
                         "sbom.go", "happy-mcp-read-check.py", "check-native-storage-layout.py",
                         "acme-public-leaf.py", "import-linux-first-policy.py"):
                write("scripts/"+name, (HERE/name).read_bytes())
            native = fixture["build"]
            for name in ("README.md","THIRD_PARTY_NOTICES.md","docs/rollback.md","docs/local-identity.md",
                         "docs/password-policy.md",*native.OPERATOR_GUIDES,"go.mod","go.sum",
                         "web/public/brand/licenses/font.txt","web/public/licenses/ip2region-MIT.md",
                         *("docs/reference/licenses/go-x-"+mod+"-LICENSE.md" for mod in ("text","sys","crypto"))):
                write(name,"fixture")
            write(".gitignore","bin/\nweb/dist/\nweb/node_modules/\n")
            write(".go-version",fixture["GO_VERSION"]+"\n")
            lock = (HERE.parent/"web/package-lock.json").read_bytes()
            write("web/package-lock.json",lock)
            project, direct = fixture["sbom"].locked_project(lock)
            write("web/package.json",json.dumps(project))
            for name, version in direct.items():
                write("web/node_modules/"+name+"/package.json",json.dumps(dict(name=name,version=version)))
            vue = write("web/node_modules/vue/LICENSE","MIT")
            write("web/dist/index.html",'<div id="app"></div><script type="module" src="/assets/a.js"></script>'
                  '<link rel="stylesheet" href="/assets/a.css">')
            for ext in ("js","css"):
                write("web/dist/assets/a."+ext,"entry")
            git("init","-q")
            git("add",".")
            git("-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-qm","fixture")
            rev, tree = git("rev-parse","HEAD"), git("rev-parse","HEAD^{tree}")
            elf = write("bin/packages/happy-demo-linux-amd64/happy",b"\x7fELF\x02\x01"+bytes(12)+b"\x3e"+bytes(45))
            target = native.target_environment("linux","amd64")
            settings = {k:v for k,v in target.items() if k!="GOARM64"}
            settings.update({"vcs":"git","vcs.revision":rev,"vcs.modified":"false"})
            web = native.web_entry_snapshot(root)
            record = dict(format="happy-native-build-verification-v2", kind="product", scope="compile-and-metadata-only",
                          sourceCommit=rev, sourceTree=tree, sourceDateEpoch=int(git("show","-s","--format=%ct")),
                          command=["sh","scripts/go.sh","build","-trimpath","-buildvcs=true","-ldflags",
                                   "-s -w","-o",str(elf),"./cmd/happy"], environment=target, exit=0,
                          path=str(elf), sha256=native.digest(elf), size=elf.stat().st_size, goVersion="go"+fixture["GO_VERSION"],
                          buildSettings=settings, webDistSHA256=web)
            receipt = write("bin/packages/native-evidence/happy-demo/amd64-product.json",json.dumps(record))
            meta = "fixture: "+record["goVersion"]+"\n\tpath\thappy.local/happy/cmd/happy\n"
            meta += "".join("\tbuild\t"+k+"="+v+"\n" for k,v in settings.items())
            core = {"bomFormat":"CycloneDX","components":[{"version":record["goVersion"]},
                    {"name":"github.com/lionsoul2014/ip2region/binding/golang","version":"v0.0.0-20261028042204-6a276cc7c4f9"}]}
            (base/"go").write_text('#!/bin/sh\nset -eu\ntest "$GOPROXY" = off\ncase "$1 $2" in\n'
                '"env GOVERSION") echo '+record["goVersion"]+';;\n"version -m") cat <<EOF\n'+meta+'EOF\n;;\n'
                '"run scripts/sbom.go") test "$3" = /proc/self/fd/0; test "$3" -ef "$EXPECTED_ELF"; cat >/dev/null; echo \''+json.dumps(core)+'\';;\n*) exit 99;; esac\n')
            (base/"npm").write_text('#!/bin/sh\nset -eu\ntest "$1 $2" = "sbom --offline"\necho \''+
                                   json.dumps(fixture["fixture_bom"](root/"web"))+'\'\n')
            for name in ("npm","go"):
                (base/name).chmod(0o700)
            cmd = [sys.executable,"-IB",str(HERE/"package-linux-portable.py"),"demo","amd64",
                   "--revision",rev,"--tree",tree,"--record-sha256",native.digest(receipt),
                   "--product-sha256",native.digest(elf),"--web-sha256",web,"--vue-license-sha256",native.digest(vue),
                   "--output-directory",str(out)]
            def invoke(*extra):
                env["EXPECTED_ELF"] = str(root/"bin/packages/happy-demo-linux-amd64/happy")
                return subprocess.run(cmd+list(extra),env={k:v for k,v in env.items() if not k.startswith("GIT_")},cwd=root,capture_output=True,text=True)
            for flag, value in zip(cmd[5::2],cmd[6::2]):
                self.assertEqual(invoke(flag,value).returncode,2,flag)
                self.assertFalse(list(out.iterdir()))
            pending = out/"happy-demo-linux-amd64.tar.gz"
            pending.symlink_to(out/"absent")
            self.assertEqual(invoke().returncode,1)
            self.assertTrue(pending.is_symlink())
            pending.unlink()
            result = invoke()
            self.assertEqual(result.returncode,0,result.stderr)
            report = json.loads(result.stdout)
            self.assertFalse(report["release"] or report["runtimeVerified"])
            dest = out/"happy-demo-linux-amd64.tar.gz"
            self.assertEqual(report["sha256"],native.digest(dest))
            self.assertEqual(invoke().returncode,1)
            self.assertEqual(report["sha256"],native.digest(dest))
            self.assertEqual(list(out.iterdir()),[dest])
            # A second invocation in a different second must not pick up
            # publication time or the gzip filename from the staging path.
            second = base/"second"
            second.mkdir(mode=0o700)
            cmd[-1] = str(second)
            time.sleep(1.05)
            again = invoke()
            self.assertEqual(again.returncode, 0, again.stderr)
            self.assertEqual(json.loads(again.stdout), report)
            self.assertEqual(dest.read_bytes(), (second/dest.name).read_bytes())
            self.assertEqual(dest.read_bytes()[:8], b"\x1f\x8b\x08\x00" + bytes(4))
            with tarfile.open(dest) as tar:
                self.assertEqual({m.mtime for m in tar}, {record["sourceDateEpoch"]})
            self.assertEqual(git("status","--porcelain"),"")

            # The original host disappears. Only one unchanged ELF/record pair
            # travels to a clean checkout, not its producer-side absolute path.
            producer = root
            root = base/"receiver"
            shutil.copytree(producer, root)
            producer.rename(base/"offline")
            received = base/"received"
            received.mkdir(mode=0o700)
            cmd[-1] = str(received)
            self.assertEqual(invoke().returncode, 1)  # local mode never relocates
            pos = cmd.index("--record-sha256")
            cmd[pos] = "--transferred-record-sha256"
            self.assertEqual(invoke("--record-sha256", cmd[pos+1]).returncode, 2)
            self.assertEqual(invoke(cmd[pos], cmd[pos+1]).returncode, 2)
            for field in (cmd[pos], "--product-sha256", "--web-sha256", "--revision"):
                index = cmd.index(field)+1
                original_pin = cmd[index]
                cmd[index] = "d"*len(original_pin)
                self.assertEqual(invoke().returncode, 1, field)
                cmd[index] = original_pin
            transferred = root/receipt.relative_to(producer)
            local = root/elf.relative_to(producer)
            approved = transferred.read_bytes()
            for path in (local, transferred):
                other = path.with_suffix(".other")
                path.rename(other)
                path.symlink_to(other)
                self.assertEqual(invoke().returncode, 1)
                path.unlink()
                path.hardlink_to(other)
                self.assertEqual(invoke().returncode, 1)
                other.unlink()
            for field in ("sourceTree", "webDistSHA256", "path", "command"):
                wrong = json.loads(approved)
                if field == "path":
                    wrong["path"] = wrong["command"][-2] = str(elf).replace("demo-", "other-")
                elif field == "command":
                    wrong["command"][-1] = "./cmd/not-happy"
                else:
                    wrong[field] = "d"*len(wrong[field])
                transferred.write_text(json.dumps(wrong))
                cmd[pos+1] = native.digest(transferred)
                self.assertEqual(invoke().returncode, 1, field)
            transferred.write_bytes(approved)
            cmd[pos+1] = native.digest(transferred)
            npm = base/"npm"
            original = npm.read_text()
            npm.write_text(original + 'cp "$RECORD" "$RECORD.other" && mv "$RECORD.other" "$RECORD"\n')
            for path in (local, transferred):
                env["RECORD"] = str(path)
                self.assertEqual(invoke().returncode, 1)
            # Exchange the ancestor and restore it with all original files
            # still on their initial inodes. No archive may be published.
            npm.write_text(original + 'mv "$PARENT" "$PARENT.other" && mv "$PARENT.other" "$PARENT"\n')
            env["PARENT"] = str(local.parent)
            self.assertEqual(invoke().returncode, 1)
            npm.write_text(original)
            self.assertFalse(list(received.iterdir()))
            result = invoke()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["sha256"], report["sha256"])
            self.assertEqual((received/dest.name).read_bytes(), dest.read_bytes())
            self.assertEqual(transferred.read_bytes(), approved)
            self.assertEqual(git("status","--porcelain"),"")

    def test_archived_roles_and_pins_match_existing_reader(self):
        with tempfile.TemporaryDirectory() as tmp:
            package = fixture["make_legacy"](Path(tmp))/fixture["LEGACY"][0]
            with tarfile.open(package) as tar:
                payload = {m.name.split("/", 1)[1]:tar.extractfile(m).read() for m in tar if m.isfile()}
            binary = Path(tmp)/"happy"
            binary.write_bytes(payload.pop("happy"))
            dest = Path(tmp)/package.name
            with binary.open("rb") as held:
                held.seek(0, os.SEEK_END)
                binary.rename(binary.with_suffix(".original"))
                binary.write_bytes(b"replacement not the reviewed product")
                tool["archive"](dest, held.fileno(), payload, 123)
            digest = hashlib.sha256(dest.read_bytes()).hexdigest()
            hashes = fixture["verify"].verify_legacy(dest, digest)
            self.assertEqual(hashes["happy"], hashlib.sha256(binary.with_suffix(".original").read_bytes()).hexdigest())
            self.assertEqual(set(hashes), set(payload) | {"happy"})
            with binary.open("rb") as held, self.assertRaises(FileExistsError):
                tool["archive"](dest, held.fileno(), payload, 123)
            with self.assertRaises(ValueError):
                fixture["verify"].verify_legacy(dest, "0"*64)

    def test_held_directory_cannot_redirect_publication(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)/"out"
            out.mkdir(mode=0o700)
            with tool["held_output"](out, out.lstat()) as held:
                with tempfile.TemporaryDirectory(dir=held) as stage:
                    path = Path(stage)/"archive"
                    path.write_bytes(b"test")
                    out.rename(out.with_name("prior"))
                    out.mkdir(mode=0o700)
                    (out/"archive").write_bytes(b"keep")
                    fixture["build"].publish_native_bundle(path, held/"archive")
                    self.assertEqual((out/"archive").read_bytes(), b"keep")
                    self.assertEqual((held/"archive").read_bytes(), b"test")
                    with self.assertRaises(ValueError):
                        fixture["build"].publish_native_bundle(path, held/"archive")

    def test_review_original_build_only(self):
        native = fixture["build"]
        a = SimpleNamespace(version="candidate", arch="amd64", revision="a"*40, tree="b"*40,
                            web_sha256="c"*64)
        with tempfile.TemporaryDirectory() as tmp:
            previous = Path.cwd()
            os.chdir(tmp)
            try:
                binary = Path.cwd()/"bin/packages/happy-candidate-linux-amd64/happy"
                binary.parent.mkdir(parents=True)
                binary.write_bytes(b"fixture")
                record = native.record_path(Path.cwd(), a.version, a.arch, "product")
                record.parent.mkdir(parents=True)
                command = ["sh","scripts/go.sh","build","-trimpath","-buildvcs=true","-ldflags",
                           "-s -w","-o",str(binary),"./cmd/happy"]
                record.write_text(json.dumps({"command":command}))
                a.record_sha256, a.product_sha256 = native.digest(record), native.digest(binary)
                reader = Mock(wraps=native)
                reader.source_identity.return_value = dict(sourceCommit=a.revision, sourceTree=a.tree)
                reader.verified_program.return_value = dict(verificationSHA256=a.record_sha256,
                                                             sha256=a.product_sha256, path=str(binary))
                reader.product_web_pin.return_value = reader.web_entry_snapshot.return_value = a.web_sha256
                self.assertEqual(tool["review"](a, reader)[0], binary)
                for key, val in (("revision","d"*40), ("tree","d"*40), ("arch","arm64"),
                                 ("record_sha256","d"*64), ("web_sha256","d"*64),
                                 ("product_sha256","d"*64), ("version","other")):
                    with self.subTest(key=key), self.assertRaises((ValueError, OSError)):
                        tool["review"](SimpleNamespace(**{**vars(a), key:val}), reader)
                record.write_text(json.dumps({"command":command[:-1]+["./cmd/other"]}))
                a.record_sha256 = native.digest(record)
                with self.assertRaisesRegex(ValueError, "build command"):
                    tool["review"](a, reader)
                binary.rename(binary.with_suffix(".old"))
                binary.symlink_to(binary.with_suffix(".old"))
                with self.assertRaisesRegex(ValueError, "regular input"):
                    tool["review"](a, reader)
            finally:
                os.chdir(previous)


if __name__ == "__main__":
    unittest.main()
