#!/usr/bin/env python3
"""Exercise the real core race runner's inventory and evidence gates offline."""
from pathlib import Path
from unittest.mock import patch
import contextlib
import io
import json
import subprocess
import unittest


source = Path(__file__).with_name("core-race.py")
runner = {"__name__": "core_race"}
exec(compile(source.read_bytes(), str(source), "exec"), runner)
ORDINARY = [f"TestFixture{i}" for i in range(34)] + ["ExampleOnly", "FuzzOnly"]


class Planner(unittest.TestCase):
    def test_all_four_lanes_are_an_exact_partition_of_local_default(self):
        with patch.dict(runner, discover_core=lambda: ORDINARY):
            def plan(argv):
                events = []
                with patch.dict(runner, run_noncore=lambda: events.append("noncore"),
                                run_core=lambda names, label, require_pass=False:
                                events.append((names, label, require_pass))):
                    runner["main"](argv)
                return events

            local = plan([])
            self.assertEqual(local[0], "noncore")
            self.assertEqual(plan(["--noncore"]), ["noncore"])
            together = []
            for lane in range(4):
                saved = plan(["--lane", str(lane)])
                expected = [local[1 + lane], local[5 + lane]]
                if lane < 2:
                    expected.append(local[9 + lane])
                    self.assertTrue(expected[-1][2])
                self.assertEqual(saved, expected)
                together.extend(saved)
            self.assertCountEqual(together, local[1:])
            self.assertCountEqual([name for names, _, _ in together for name in names],
                                  ORDINARY + list(runner["matrices"]))

    def test_invalid_lane_and_empty_required_shard_fail(self):
        with contextlib.redirect_stderr(io.StringIO()):
            for args in (["--lane", "-1"], ["--lane", "4"], ["--noncore", "--lane", "0"]):
                with self.assertRaises(SystemExit):
                    runner["main"](args)
        with patch.dict(runner, discover_core=lambda: ORDINARY[:7]), self.assertRaises(SystemExit):
            runner["run_suite"](0)

    def test_exact_list_receipt_and_no_hidden_unknown_registered_tests(self):
        core = runner["core"]
        primary = ORDINARY + list(runner["matrices"])
        summary = f"ok  \t{core}\t0.012s"
        built = "\n".join(primary + [summary, ""])
        with patch.object(subprocess, "check_output", return_value=built) as go:
            self.assertEqual(runner["discover_core"](), ORDINARY)
            go.assert_called_once_with(
                runner["test"] + ["-list=^(Test|Example|Fuzz)", "./internal/core"], text=True)
        for names, tail in ((primary[:-1], summary), (primary + [ORDINARY[0]], summary),
                            (primary, "ok\tother\t0.03s"), (primary + ["Test.*"], summary)):
            with self.subTest(tail=tail, last=names[-1]), patch.object(
                subprocess, "check_output", return_value="\n".join(names + [tail, ""])
            ), self.assertRaises(SystemExit):
                runner["discover_core"]()


class Receipts(unittest.TestCase):
    def test_requires_exact_case_child_and_package_events(self):
        name = ORDINARY[0]
        child = name + "/literal/slash"
        target = runner["core"]

        def entry(action, test=None):
            return {"Package": target, "Action": action, **({"Test": test} if test else {})}

        def validate(events, failed):
            stream = io.StringIO("".join(json.dumps(e) + "\n" for e in events))
            with patch.object(subprocess, "Popen") as go, contextlib.redirect_stdout(io.StringIO()):
                proc = go.return_value.__enter__.return_value
                proc.stdout = stream
                proc.wait.return_value = 0
                if failed:
                    with self.assertRaises(SystemExit):
                        runner["run_core"]([name], name, require_pass=True)
                else:
                    runner["run_core"]([name], name, require_pass=True)
                go.assert_called_once_with(
                    runner["test"] + ["-json", f"-run=^({name})$", "./internal/core"],
                    stdout=subprocess.PIPE, text=True)

        passed = [entry("start"), entry("run", name), entry("run", child),
                  entry("pass", child), entry("pass", name), entry("pass")]
        validate(passed, False)
        for drift in (passed[:2] + passed[3:], passed[:3] + passed[4:], passed[:-1], passed[1:],
                      passed + [entry("run", name)], passed[:4] + [entry("skip", name), passed[-1]],
                      passed + [entry("run", ORDINARY[1])]):
            validate(drift, True)


if __name__ == "__main__":
    unittest.main()
