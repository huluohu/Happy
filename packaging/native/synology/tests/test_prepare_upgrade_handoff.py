"""Real local unsigned archives with synthetic ELF, operator notes and V2 inventory."""
import argparse
import contextlib
import io
import json
import runpy
from pathlib import Path
import unittest

import test_build_spk as fixture

HERE = Path(__file__).resolve().parents[1]
job = runpy.run_path(str(HERE/"prepare-upgrade-handoff.py"))
sha = fixture.sha


class Handoff(unittest.TestCase):
    def setUp(self):
        self.f = fixture.BuildSPK()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.base = self.f.base
        self.out = self.base/"transfer"
        self.out.mkdir(mode=0o700)
        self.old = self.package("before", "1.9-9")
        self.new = self.package("after", "1.10-10")
        self.approved = sha(self.f.program)
        b = job["backup"]
        def item(data):
            return dict(mode=0o600, size=len(data), sha256=sha(data))
        app = {key:item(b"private") for key in b["APP"]}
        app[b["MARKER"]] = item(b"happy-identity-required-v1\n")
        self.registration = app[b["REG"]]["sha256"]
        self.record = dict(format=b["V2"], binary=self.approved, registration=self.registration,
            observation="f"*64, archives=dict(app="2"*64, media="3"*64),
            members=dict(app=app, media={b["INDEX"]:item(b"secret index")}))
        self.match, self.receipt = self.base/"comparison", self.base/"receipt.json"
        self.seal()

    def package(self, label, version, target="geminilake", minimum="7.2-72806", machine=62):
        self.f.payload(machine)
        parent = self.base/label
        binary = self.base/(label+".bin")
        binary.write_bytes(self.f.program)
        binary.chmod(0o755)
        spk = job["spk"]
        record = job["stage"].prepare(argparse.Namespace(binary=binary,
            binary_sha256=sha(self.f.program), icons=self.f.stage, version=version, dsm_arch=target,
            minimum_dsm=minimum, revision=fixture.REV, tree=fixture.TREE, output=parent))
        review = parent/"review.json"
        archive = parent/"release.spk"
        digest = spk.assemble(archive, spk.read_stage(parent/"stage", record))
        return [str(review), sha(review.read_bytes()), str(archive), digest]

    def seal(self):
        raw = job["backup"]["canonical"](self.record)
        self.receipt.write_bytes(raw)
        self.match.write_text("matched-v2 "+sha(raw)+"\n")
        for p in (self.receipt, self.match):
            p.chmod(0o600)
        self.args = ["--prior", *self.old, "--next", *self.new, "--dsm-arch", "geminilake",
                     "--installed-version", "1.9-9", "--dsm-version", "7.2-72806",
                     "--receipt", str(self.receipt), "--receipt-sha256", sha(raw),
                     "--registration-sha256", self.registration, "--comparison", str(self.match),
                     "--output", str(self.out/"Happy-1.10-10-geminilake.spk")]

    def run_cli(self, args, ok=False):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            if ok:
                job["main"](args)
            else:
                with self.assertRaises(SystemExit):
                    job["main"](args)
                self.assertEqual(out.getvalue(), "")
        for token in (self.record["observation"], self.registration, sha(b"secret index"), str(self.base)):
            self.assertNotIn(token, out.getvalue()+err.getvalue())
        if ok:
            return json.loads(out.getvalue())

    def test_package_handoff_is_exact_and_not_authority(self):
        result = self.run_cli(self.args, True)
        self.assertEqual(result["status"], "unsigned-handoff-copied")
        self.assertEqual(result["archiveSHA256"], self.new[-1])
        self.assertFalse(result["installationAuthorized"])
        self.assertFalse(result["liveStateVerified"])
        self.assertEqual(result["comparisonSource"], "operator-supplied")
        current = Path(self.args[-1])
        self.assertEqual(current.read_bytes(), Path(self.new[2]).read_bytes())
        self.run_cli(self.args)
        self.assertEqual(sha(current.read_bytes()), self.new[-1])

    def test_arm_handoff_does_not_accept_other_elf_or_trailing_bytes(self):
        self.old = self.package("arm-before","1.9-9","rtd1619b", machine=183)
        self.new = self.package("arm-after","1.10-10","rtd1619b", machine=183)
        self.seal()
        self.args[self.args.index("--dsm-arch")+1] = "rtd1619b"
        self.args[-1] = str(self.out/"Happy-1.10-10-rtd1619b.spk")
        self.run_cli(self.args)
        self.record["binary"] = sha(self.f.program)
        self.seal()
        self.args[self.args.index("--dsm-arch")+1] = "rtd1619b"
        self.args[-1] = str(self.out/"Happy-1.10-10-rtd1619b.spk")
        for package, i in ((self.old, 4), (self.new, 9)):
            path = Path(package[2])
            original = path.read_bytes()
            path.write_bytes(original+b"noncanonical")
            changed = self.args.copy()
            changed[i] = sha(path.read_bytes())
            self.run_cli(changed)
            path.write_bytes(original)
            self.assertEqual(list(self.out.iterdir()), [])
        self.run_cli(self.args, True)
        self.assertEqual(sha(Path(self.args[-1]).read_bytes()), self.new[-1])

    def test_reject_other_pins_version_and_comparison(self):
        for i in (2,4,7,9,self.args.index("--receipt-sha256")+1,self.args.index("--registration-sha256")+1):
            args = self.args.copy()
            args[i] = "e"*64
            self.run_cli(args)
        for flag, value in (("--installed-version","1.8-8"),("--dsm-arch","x86_64"),("--dsm-version","7.2-72805")):
            args = self.args.copy()
            args[args.index(flag)+1] = value
            self.run_cli(args)
        self.run_cli(self.args+["--dsm-arch","geminilake"])
        self.match.write_text("cold-verified-v2 "+sha(self.receipt.read_bytes())+"\n")
        self.run_cli(self.args)
        self.match.write_text("matched-v2 "+"e"*64+"\n")
        self.run_cli(self.args)
        self.assertEqual(list(self.out.iterdir()), [])

    def test_reject_regression_and_different_platform_and_changed_artifact(self):
        for i, fields in enumerate((("1.8-11",), ("1.10-9",), ("1.10-10","x86_64"),
                                    ("1.10-10","geminilake","7.3-75000"))):
            self.new = self.package("other"+str(i), *fields)
            self.seal()
            self.args[-1] = str(self.out/("Happy-"+fields[0]+"-geminilake.spk"))
            self.run_cli(self.args)
        self.new = self.package("spliced","1.10-10")
        self.seal()
        Path(self.new[2]).write_bytes(Path(self.old[2]).read_bytes())
        self.run_cli(self.args)
        self.assertEqual(list(self.out.iterdir()), [])

    def test_reject_unrelated_receipt_even_if_operator_repins(self):
        self.record["binary"] = "e"*64
        self.seal()
        self.run_cli(self.args)
        self.record["binary"] = self.approved
        self.record["members"]["app"]["state.json"]["mode"] = 0o644
        self.seal()
        self.run_cli(self.args)
        self.assertEqual(list(self.out.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
