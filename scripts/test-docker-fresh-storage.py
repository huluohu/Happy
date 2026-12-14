"""No daemon: exercise the real local context guard with synthetic transport."""
import os
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import patch

guard = runpy.run_path(str(Path(__file__).resolve().parents[1] / "docker/check-fresh-storage.py"))
socket = "unix:///var/run/docker.sock"
engine = b"local-engine-1"
session = socket + " " + engine.decode() + " owned"


class FreshProject(unittest.TestCase):
    def run_case(self, phase, fault="", token=session):
        calls = []

        def execute(argv, env, timeout):
            self.assertFalse(any(key.startswith(("DOCKER_", "COMPOSE_", "HAPPY_")) for key in env))
            calls.append(argv)
            if argv[:3] == ["docker", "context", "inspect"]:
                return b'"tcp://remote:2376"' if fault == "remote" else b'"unix:///var/run/docker.sock"'
            self.assertEqual(argv[:3], ["docker", "--host", socket])
            args = argv[3:]
            if args[0] == "info":
                if fault == "unknown":
                    return b""
                return b"local-engine-2" if fault == "switch" and len(calls) > 2 else engine
            if args[0] == "ps":
                self.assertEqual(args, ["ps", "--all", "--quiet", "--filter", "label=com.docker.compose.project=owned"])
                return b"old\n" if fault == "container" else b""
            if args[:2] == ["volume", "ls"]:
                self.assertEqual(args[2:], ["--quiet", "--filter", "name=owned_happy_data"])
                if fault == "error":
                    raise subprocess.CalledProcessError(1, argv)
                return {"exists": b"owned_happy_data\n", "bad": b"???\n"}.get(fault, b"owned_happy_data_2\n")
            self.assertEqual(args, ["volume", "inspect", "--format", guard["FIELDS"], "owned_happy_data"])
            return b"" if fault == "wrong" else b'"owned_happy_data" "local" "local" true "owned" "happy_data" "2026-01-01T00:00:00Z"\n'

        with patch.dict(os.environ, {"DOCKER_HOST": "tcp://remote" if fault == "env" else "",
                                     "DOCKER_CONTEXT": "other" if fault == "context" else "",
                                     "COMPOSE_PROJECT_NAME": "other", "HAPPY_PORT": "1"}, clear=True):
            return guard["verify"]("owned", phase, token, execute)

    def test_guide_guards_actual_import_and_preserves_input(self):
        guide = (Path(__file__).resolve().parents[1] / "docs/docker.md").read_text()
        start = "_happy_split_checked() ("
        wrapper = start + guide.split(start, 1)[1].split("happy_split_prepare &&", 1)[0]
        for name in ("management-tls.json", "management-ca.pem"):
            wrapper = wrapper.replace('< "$1/' + name + '"', "<<< sample")
        transport = r"""
        cat() { echo receiver; }
        sha256sum() { echo fake; }
        docker() {
          [[ "$1" == --host && "$2" == unix:///var/run/docker.sock && "$3" == compose ]] || exit 9
          shift 9
          if [[ "$1" == config ]]; then echo '{}'; return "$render"; fi
          read -r input
          [[ "$input" == sample ]] || exit 4
          if [[ "$phase" == first ]]; then return "$first"; fi
          echo called
        }
        python3() {
          if [[ "$2" == docker/check-fresh-storage.py ]]; then
            if [[ "$4" == probe ]]; then echo 'unix:///var/run/docker.sock engine-1 owned'; return 0; fi
            [[ "$5" == "unix:///var/run/docker.sock engine-1 owned"* ]] || exit 6
            if [[ "$4" == record ]]; then echo "$5 timestamp"; return "$record"; fi
            echo unix:///var/run/docker.sock
            return "$guard"
          fi
          read -r line
          [[ "$line" == '{}' ]] || exit 8
          return "$verify"
        }
        PROJECT=owned; PIN=fixture; PAIR_DIR=/fixture; APPROVED_PAIR_SHA256=fixture; SOURCE_COMMIT=fixture
        ARCH=amd64; IMAGE_ID=test; APPROVED_ARCHIVE_SHA256=archive; EXPECTED_STORAGE_DIR=/srv/owned
        render=0;guard=0;verify=0;first=0;record=0
        """
        for fault in ("", "render=1", "verify=1", "guard=1", "first=1", "record=1", "skip", "reprobe", "changed"):
            script = transport + wrapper + "\nhappy_split_prepare || exit 8\n"
            if fault != "skip":
                if "=" in fault:
                    script += fault + "\n"
                script += "happy_split_initial_tls /fixture >/dev/null\n"
            if fault == "reprobe":
                script += "happy_split_prepare || exit 8\n"
            if fault == "changed":
                script += "happy_split_session=other\n"
            script += "render=0;guard=0;verify=0;echo sample | happy_split run followup\n"
            result = subprocess.run(["/bin/bash", "-c", script], env={"PATH": "/nonexistent"},
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
            with self.subTest(fault=fault):
                self.assertEqual(result.returncode == 0, not fault, result.stderr)
                self.assertEqual(result.stdout, b"" if fault else b"called\n")

    def test_fresh_then_existing(self):
        self.assertEqual(self.run_case("probe", token=""), session)
        self.assertEqual(self.run_case("first"), socket)
        marker = session + " 2026-01-01T00:00:00Z"
        self.assertEqual(self.run_case("record"), marker)
        self.assertEqual(self.run_case("next", token=marker), socket)
        with self.assertRaises(ValueError):
            self.run_case("next", token=marker.replace("01T", "02T"))
        with self.assertRaises(ValueError):
            self.run_case("next", token=session)
        for phase in ("probe", "first"):
            for fault in ("container", "exists", "error", "bad", "switch", "remote", "unknown", "env", "context"):
                with self.subTest(phase=phase, fault=fault), self.assertRaises((ValueError, subprocess.CalledProcessError)):
                    self.run_case(phase, fault, "" if phase == "probe" else session)
        for phase in ("first", "next"):
            for token in ("", session + "2", session.replace("engine-1", "engine-2"), session.replace("var", "other")):
                with self.subTest(phase=phase, token=token), self.assertRaises(ValueError):
                    self.run_case(phase, token=token)
        with self.assertRaises(ValueError):
            self.run_case("next", "wrong", marker)


if __name__ == "__main__":
    unittest.main()
