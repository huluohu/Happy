"""Mutate a real resolved Compose profile, not source text or mock networking."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from ingress_profile import validate, validate_runtime


class IngressProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parent.parent
        env = dict(os.environ, HAPPY_PORT='16666', HAPPY_INGRESS_PORT='18085')
        cls.config = json.loads(subprocess.check_output(['docker','compose','--project-directory',str(root),'--profile','loopback-ingress',
            '-f',str(root/'docker/compose/source.yml'),'-f',str(root/'docker/compose/compat/network-demo.yml'),
            '-f',str(root/'docker/compose/compat/ingress.yml'),'config','--format','json'],env=env,timeout=30))

    def test_real_reviewed_profile_is_accepted(self):
        validate(self.config)

    def test_expanded_exposure_and_authority_are_rejected(self):
        changes = [
            lambda c: c['services']['ingress'].update(cap_add=['NET_ADMIN']),
            lambda c: c['services']['ingress']['security_opt'].append('seccomp=unconfined'),
            lambda c: c['services']['ingress']['build'].update(context='/tmp/other-context'),
            lambda c: c['services']['ingress'].update(image='unreviewed:latest'),
            lambda c: c['services']['ingress'].update(pull_policy='always'),
            lambda c: c['services']['ingress'].update(pid='host'),
            lambda c: c['services']['happy'].update(cap_add=['SYS_ADMIN']),
            lambda c: c['services']['happy'].update(entrypoint=['unexpected']),
            lambda c: c['services']['happy'].update(devices=['/dev/mem:/dev/mem']),
            lambda c: c['services']['happy']['build'].update(context='/tmp/other-context'),
            lambda c: c['services']['happy'].update(image='unreviewed:latest'),
            lambda c: c['services']['happy']['healthcheck'].update(test=['CMD','arbitrary']),
            lambda c: c['services']['happy']['volumes'].append({'type':'bind','source':'/var/run/docker.sock','target':'/socket'}),
            lambda c: c['networks']['ingress'].setdefault('driver_opts',{}).update({'com.docker.network.bridge.enable_ip_masquerade':'true'}),
            lambda c: c['services']['ingress']['ports'][0].update(host_ip='0.0.0.0'),
            lambda c: c['services']['ingress']['ports'][0].update(published='18086'),
            lambda c: c['services']['ingress']['ports'][0].update(protocol='udp'),
            lambda c: c['services']['ingress']['environment'].update(HAPPY_INGRESS_PORT='16666'),
            lambda c: c['services']['ingress']['networks'].update(default={}),
            lambda c: c['services']['ingress']['networks'].update(business={}),
            lambda c: c['services']['ingress']['networks']['ingress_transport'].update(ipv4_address='172.30.86.4'),
            lambda c: c['networks']['ingress_transport'].update(internal=False),
            lambda c: c['networks']['ingress']['ipam']['config'][0].update(gateway='172.30.87.9'),
            lambda c: c['services']['ingress'].update(read_only=False),
            lambda c: c['services']['ingress'].update(privileged=True),
            lambda c: c['services']['ingress'].update(volumes=[{'source':'/var/run/docker.sock','target':'/docker.sock'}]),
            lambda c: c['services']['ingress'].update(command=['arbitrary-command']),
            lambda c: c['services']['ingress'].update(environment={'HAPPY_INGRESS_PORT':'18085','EXTRA':'value'}),
            lambda c: c['services']['happy']['ports'][0].update(host_ip='0.0.0.0'),
            lambda c: c['services']['happy']['networks']['ingress_transport'].update(ipv4_address='172.30.86.9'),
        ]
        for index, mutate in enumerate(changes):
            with self.subTest(index=index):
                value = copy.deepcopy(self.config)
                mutate(value)
                with self.assertRaises(ValueError):
                    validate(value)

    def test_supplied_profile_is_offline_and_cannot_claim_runtime_check(self):
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "docker"
            calls = Path(td) / "calls"
            fake.write_text("""#!/usr/bin/env python3
import os, sys
from pathlib import Path
with Path(os.environ["FAKE_DOCKER_CALLS"]).open("a") as f:
    f.write(repr(sys.argv[1:]))
print("29.8.2" if sys.argv[1] == "version" else "2.40.0")
""")
            fake.chmod(0o700)
            test = subprocess.run([sys.executable, str(Path(__file__).with_name("check-ingress-profile.py")), "--stdin"],
                                  input=json.dumps(self.config), text=True, capture_output=True, timeout=10,
                                  env={**os.environ, "PATH": td+os.pathsep+os.environ["PATH"],
                                       "FAKE_DOCKER_CALLS": str(calls)})
            self.assertEqual(test.returncode, 0, test.stderr)
            self.assertFalse(calls.exists(), "stdin check contacted the current Docker context")
            self.assertIn("runtime not checked", test.stdout)
            bad = copy.deepcopy(self.config)
            bad["services"]["ingress"]["ports"][0]["host_ip"] = "0.0.0.0"
            rejected = subprocess.run([sys.executable, str(Path(__file__).with_name("check-ingress-profile.py")), "--stdin"],
                                      input=json.dumps(bad), text=True, capture_output=True, timeout=10,
                                      env={**os.environ, "PATH": td+os.pathsep+os.environ["PATH"],
                                           "FAKE_DOCKER_CALLS": str(calls)})
            self.assertEqual(rejected.returncode, 1)
            self.assertEqual(rejected.stdout, "")
            self.assertFalse(calls.exists())

    def test_old_localhost_mapping_or_gateway_unsupported_runtime_rejected(self):
        validate_runtime('29.8.2','2.40.0')
        for engine,compose in [('27.5.1','2.40.0'),('29.8.2','2.32.4'),('28.0.0-rc1','2.40.0')]:
            with self.subTest(engine=engine,compose=compose), self.assertRaises(ValueError):
                validate_runtime(engine,compose)


if __name__ == '__main__':
    unittest.main()
