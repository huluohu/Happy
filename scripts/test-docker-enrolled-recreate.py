"""Pure orchestration fixtures. Never opens a socket or invokes Docker."""
import ast
import json
import os
import sys
from pathlib import Path
import unittest
from docker_enrolled_recreate import check_enrolled_recreate, check_fixture_log_segment, inspect_upgrade_images

PROJECT = 'happy-docker-test-000000000000'
OLD, NEW = '1' * 64, '2' * 64
BASE_IMAGE, NEXT_IMAGE = 'sha256:' + 'a' * 64, 'sha256:' + 'b' * 64
MARKER = {'name':'docker-enrolled-fixture', 'listen':'127.0.0.1:21083',
          'target':'127.0.0.1:21084', 'enabled':False}
OWNER = {'username':'fixture-owner', 'password':'inert synthetic password'}
TOKEN = 'local synthetic token'


class Fake:
    def __init__(self, fault=''):
        self.fault = fault
        self.recreated = False
        self.image_selected = False
        self.old, self.fresh, self.denied = object(), object(), object()
        self.timeline = []
        self.assertions = unittest.TestCase()

    def dc(self, *args):
        if args == ('ps', '-q', 'happy'):
            return ((NEW if self.recreated and self.fault != 'same-id' else OLD) + '\n').encode()
        self.assertions.assertEqual(args, ('up', '-d', '--no-build', '--force-recreate', '--wait', '--wait-timeout', '45', 'happy'))
        self.timeline.append('recreate')
        self.recreated = True

    def execute(self, args):
        self.assertions.assertEqual(args, ['docker', 'inspect', NEW if self.recreated and self.fault != 'same-id' else OLD])
        return json.dumps([{
            'Id': args[-1],
            'Image': (NEXT_IMAGE if self.fault == 'wrong-original' or
                      (self.recreated and self.image_selected and self.fault != 'wrong-upgrade') else BASE_IMAGE),
            'Config': {'Labels':{
                'com.docker.compose.project': 'wrong' if self.fault == 'wrong-project' else PROJECT,
                'com.docker.compose.service': 'happy',
            }},
            'State': {'Health':{'Status':'unhealthy' if self.recreated and self.fault == 'unhealthy' else 'healthy'}},
            'Mounts': [{'Type':'volume', 'RW':True, 'Name':PROJECT+'_happy_data',
                        'Destination':'/var/lib/happy', 'Source':'changed-private-path' if self.recreated and self.fault == 'changed-volume' else 'initial-private-path',
                        'Driver':'local'}],
        }]).encode()

    def login(self, payload):
        self.assertions.assertEqual(payload, OWNER)
        self.assertions.assertTrue(self.recreated)
        self.timeline.append('fresh-owner')
        return self.fresh

    def request(self, path, payload=None, opener=None):
        if path == '/api/preview':
            self.assertions.assertIs(opener, self.old)
            self.assertions.assertEqual(payload, MARKER)
            self.timeline.append('preview')
            return 200, json.dumps({'id':'owned-plan'}).encode()
        if path == '/api/execute':
            self.assertions.assertIs(opener, self.old)
            self.assertions.assertTrue(payload['confirm'])
            self.assertions.assertEqual(payload['planId'], 'owned-plan')
            self.timeline.append('execute')
            return 200, b'{"status":"succeeded"}'
        if path == '/api/auth/mode':
            return 200, b'{"kind":"local-account"}'
        if path == '/api/login':
            self.assertions.assertIs(opener, self.denied)
            self.assertions.assertEqual(payload, {'token':TOKEN})
            self.timeline.append('bootstrap-denied')
            return (200 if self.fault == 'bootstrap-accepted' else 401), b'{}'
        self.assertions.assertEqual(path, '/api/state')
        if opener is self.old and self.recreated:
            self.timeline.append('old-cookie')
            return (200 if self.fault == 'old-cookie-accepted' else 401), b'{}'
        self.assertions.assertIs(opener, self.fresh if self.recreated else self.old)
        self.timeline.append('read-after' if self.recreated else 'read-before')
        marker = dict(MARKER)
        if self.recreated and self.fault == 'lost-state':
            marker['target'] = '127.0.0.1:19999'
        return 200, json.dumps({'services':[marker]}).encode()

    def select_upgrade(self):
        self.assertions.assertFalse(self.recreated)
        self.timeline.append('select-upgrade')
        self.image_selected = True

    def run(self, upgrade=False, same_image=False):
        options = ({'expected_images': (BASE_IMAGE, BASE_IMAGE if same_image else NEXT_IMAGE),
                    'select_upgrade': self.select_upgrade} if upgrade else {})
        return check_enrolled_recreate(
            self.dc, self.execute, self.request, self.login,
            PROJECT, self.old, OWNER, TOKEN, lambda: self.denied, **options,
        )


class EnrolledRecreateTest(unittest.TestCase):
    def test_exact_order_and_return_fresh_client(self):
        fixture = Fake()
        self.assertIs(fixture.run(), fixture.fresh)
        self.assertEqual(fixture.timeline, [
            'preview','execute','read-before','recreate','old-cookie',
            'fresh-owner','read-after','bootstrap-denied',
        ])

    def test_upgrade_checks_both_running_image_ids_and_keeps_the_volume(self):
        fixture = Fake()
        self.assertIs(fixture.run(upgrade=True), fixture.fresh)
        self.assertEqual(fixture.timeline, [
            'preview','execute','read-before','select-upgrade','recreate',
            'old-cookie','fresh-owner','read-after','bootstrap-denied',
        ])

    def test_operator_recreates_after_marker_and_is_not_followed_by_a_second_up(self):
        fix = Fake()

        def operator(source):
            self.assertEqual(source, OLD)
            self.assertEqual(fix.timeline, ["preview", "execute", "read-before"])
            fix.timeline.append("operator")
            fix.image_selected, fix.recreated = True, True

        fresh = check_enrolled_recreate(fix.dc, fix.execute, fix.request, fix.login,
            PROJECT, fix.old, OWNER, TOKEN, lambda: fix.denied,
            expected_images=(BASE_IMAGE, NEXT_IMAGE), operator_recreate=operator)
        self.assertIs(fresh, fix.fresh)
        self.assertEqual(fix.timeline[3:], [
            "operator", "old-cookie", "fresh-owner", "read-after", "bootstrap-denied",
        ])

    def test_upgrade_rejects_retagged_image_and_wrong_runtime_images(self):
        for fault, same, selected in [('same', True, False), ('wrong-original', False, False),
                                      ('wrong-upgrade', False, True), ('changed-volume', False, True)]:
            with self.subTest(fault=fault):
                fixture = Fake(fault)
                with self.assertRaises(AssertionError):
                    fixture.run(upgrade=True, same_image=same)
                self.assertEqual(fixture.image_selected, selected)
                self.assertNotIn('fresh-owner', fixture.timeline)

    def test_local_images_require_distinct_ids_revisions_and_same_linux_architecture(self):
        before = {'Id': BASE_IMAGE, 'Config': {'Labels': {'org.opencontainers.image.revision': '1' * 40}},
                  'Os': 'linux', 'Architecture': 'amd64'}
        after = {'Id': NEXT_IMAGE, 'Config': {'Labels': {'org.opencontainers.image.revision': '2' * 40}},
                 'Os': 'linux', 'Architecture': 'amd64'}
        calls = []

        def invoke(next_image, previous_ref='happy-prev:local'):
            def execute(argv):
                calls.append(argv)
                return json.dumps([before if argv[-1] == 'happy-prev:local' else next_image]).encode()
            return inspect_upgrade_images(execute, previous_ref, 'happy-next:local')

        self.assertEqual(invoke(after), ((BASE_IMAGE, '1' * 40, 'amd64'), (NEXT_IMAGE, '2' * 40, 'amd64')))
        self.assertEqual(calls, [['docker','image','inspect','happy-prev:local'],
                                 ['docker','image','inspect','happy-next:local']])
        for value in (before, dict(after, Id=BASE_IMAGE), dict(after, Config=before['Config']),
                      dict(after, Config={'Labels': None}), dict(after, Architecture='arm64'),
                      dict(after, Os='windows')):
            with self.subTest(value=value), self.assertRaises(AssertionError):
                invoke(value)
        calls.clear()
        with self.assertRaises(AssertionError):
            invoke(after, 'remote.example/happy-prev:local')
        self.assertEqual(calls, [])

    def test_harness_checks_original_logs_before_replacing_and_checking_tail(self):
        main = Path(__file__).with_name('check-docker-deployment.py').read_text()
        ast.parse(main)
        slots = [
            "start_same_healthy(execute, stopped['Id'])",
            "compose + ['logs', '--no-color', 'happy']",
            "client = check_enrolled_recreate(",
            "compose + ['logs', '--no-color', '--tail', '200', 'happy']",
            "compose + ['down', '--volumes', '--remove-orphans']",
        ]
        indices = [main.index(slot) for slot in slots]
        self.assertEqual(indices, sorted(set(indices)))

    def test_same_container_start_checks_exact_engine_health(self):
        from docker_enrolled_recreate import start_same_healthy
        cid = "a" * 64
        calls = []
        states = iter(["starting", "healthy"])

        def execute(args, *, timeout):
            calls.append(args)
            self.assertGreater(timeout, 0)
            if args == ["docker", "start", cid]:
                return (cid + "\n").encode()
            return json.dumps([{"Id": cid, "State": {"Running": True, "Health": {"Status": next(states)}}}]).encode()

        start_same_healthy(execute, cid)
        self.assertEqual(calls, [["docker", "start", cid]] + [["docker", "inspect", cid]] * 2)

        def replaced(args, *, timeout):
            if args[1] == "start":
                return (cid + "\n").encode()
            return json.dumps([{"Id": "b" * 64, "State": {"Running": True, "Health": {"Status": "healthy"}}}]).encode()

        with self.assertRaisesRegex(AssertionError, "started container identity differs"):
            start_same_healthy(replaced, cid)

    def test_disposable_log_check_reads_both_streams_and_fails_redacted(self):
        secret = b'inert-test-value'
        for fragment in ('stdout', 'stderr'):
            with self.subTest(fragment=fragment):
                cmd = [sys.executable, '-c', f"import sys; sys.{fragment}.write({secret.decode()!r})"]
                with self.assertRaisesRegex(AssertionError, '^owned fixture secret found in logs$'):
                    check_fixture_log_segment(cmd, os.environ, (secret,), 256)
        clean = [sys.executable, '-c', "import sys; print('safe'); sys.stderr.write('notice')"]
        self.assertIsNone(check_fixture_log_segment(clean, os.environ, (secret,), 256))
        for detail, program, bound, timeout in (
            ('exit', "import sys; print('never echo err', file=sys.stderr); sys.exit(1)", 256, 2),
            ('overflow', "print('private' * 1000)", 64, 2),
            ('timeout', "import time; time.sleep(3)", 64, .25),
        ):
            with self.subTest(detail=detail):
                cmd = [sys.executable, '-c', program]
                with self.assertRaisesRegex(AssertionError, '^owned fixture log check failed$'):
                    check_fixture_log_segment(cmd, os.environ, (secret,), bound, timeout)

    def test_each_qualification_boundary_is_required(self):
        for fault in ('wrong-project','same-id','changed-volume','unhealthy',
                      'old-cookie-accepted','bootstrap-accepted','lost-state'):
            with self.subTest(fault=fault):
                fixture = Fake(fault)
                with self.assertRaises(AssertionError):
                    fixture.run()
                if fault == 'wrong-project':
                    self.assertFalse(fixture.recreated)


if __name__ == '__main__':
    unittest.main()
