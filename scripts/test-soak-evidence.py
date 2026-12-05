"""Synthetic evidence only: no workload, socket, clock wait, or service launch."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from verify_soak_evidence import verify, read_json, EvidenceError

RUN = '0' * 32
REV = 'a' * 40
SHA = 'b' * 64
IMG = 'sha256:' + 'c' * 64
BOOT = '11111111-1111-1111-1111-111111111111'
N = 865


def synthetic(compose=False):
    manifest = {
        'schema': 1, 'runId': RUN, 'revision': REV, 'artifactSha256': SHA,
        'mode': 'compose' if compose else 'native', 'imageId': IMG if compose else None,
        'cadenceMs': 300000, 'maxGapMs': 300000,
    }
    source = {
        'bootId': BOOT, 'pid': 42, 'processStartTicks': 100,
        'containerId': 'd' * 64 if compose else None,
        'containerStartUnixMs': 1900000000000 if compose else None,
    }
    trace = {'schema': 1, 'samples': []}
    for seq in range(N):
        row = {
            'sequence': seq, 'elapsedMs': seq * 300000, 'runId': RUN, 'revision': REV,
            'artifactSha256': SHA, 'mode': manifest['mode'], 'imageId': manifest['imageId'],
            'identity': dict(source), 'health': 'ready',
            'workloads': {'authenticated_state': 'ok', 'file_byte_match': 'ok',
                          'scheduled_observation': 'ok', 'public_assets': 'ok'},
            'metrics': {'postGcHeapBytes': 42, 'fdCount': 5, 'childCount': 0, 'diskBytes': 77},
        }
        trace['samples'].append(row)
    return manifest, trace


class SoakEvidenceTest(unittest.TestCase):
    def test_two_modes_accept_continuity_only_even_if_growth_is_unassessed(self):
        for compose in (False, True):
            with self.subTest(compose=compose):
                manifest, trace = synthetic(compose)
                trace['samples'][-1]['metrics']['postGcHeapBytes'] *= 1000
                self.assertEqual(verify(manifest, trace), {
                    'status': 'continuity-well-formed', 'growth': 'not-assessed',
                    'revision': REV, 'samples': N, 'elapsedMs': 259200000,
                })

    def test_rejects_stitched_interrupted_missing_faulty_or_unpinned_evidence(self):
        def update(body, **kw):
            body.update(kw)
        negatives = (
            ('short', lambda t: t['samples'].pop()),
            ('missing sequence', lambda t: t['samples'].pop(3)),
            ('not initial', lambda t: update(t['samples'][0], elapsedMs=1)),
            ('duplicate sequence', lambda t: update(t['samples'][3], sequence=2)),
            ('nonmonotonic', lambda t: update(t['samples'][3], elapsedMs=600000)),
            ('sampling gap', lambda t: update(t['samples'][3], elapsedMs=900001)),
            ('run stitched', lambda t: update(t['samples'][3], runId='1' * 32)),
            ('revision drift', lambda t: update(t['samples'][3], revision='f' * 40)),
            ('checksum drift', lambda t: update(t['samples'][3], artifactSha256='a' * 64)),
            ('unhealthy', lambda t: update(t['samples'][3], health='starting')),
            ('workload fails', lambda t: update(t['samples'][3]['workloads'], file_byte_match='failed')),
            ('workload absent', lambda t: t['samples'][3]['workloads'].pop('authenticated_state')),
            ('unknown workload', lambda t: update(t['samples'][3]['workloads'], custom='ok')),
            ('boot restart', lambda t: update(t['samples'][3]['identity'], bootId='2' + BOOT[1:])),
            ('pid replacement', lambda t: update(t['samples'][3]['identity'], pid=43)),
            ('pid reuse', lambda t: update(t['samples'][3]['identity'], processStartTicks=101)),
            ('container replacement', lambda t: update(t['samples'][3]['identity'], containerId='e' * 64)),
            ('container restart', lambda t: update(t['samples'][3]['identity'], containerStartUnixMs=1900000000001)),
            ('image drift', lambda t: update(t['samples'][3], imageId='sha256:' + 'e' * 64)),
            ('missing heap', lambda t: t['samples'][3]['metrics'].pop('postGcHeapBytes')),
            ('rss substitute', lambda t: update(t['samples'][3]['metrics'], rssBytes=42)),
            ('negative children', lambda t: update(t['samples'][3]['metrics'], childCount=-1)),
            ('boolean fd', lambda t: update(t['samples'][3]['metrics'], fdCount=True)),
            ('nonfinite disk', lambda t: update(t['samples'][3]['metrics'], diskBytes=float('nan'))),
            ('unknown raw field', lambda t: update(t['samples'][3], rawLog='not accepted')),
        )
        manifest, trace = synthetic(True)
        for why, change in negatives:
            with self.subTest(why=why):
                candidate = copy.deepcopy(trace)
                change(candidate)
                with self.assertRaises(EvidenceError):
                    verify(manifest, candidate)
        for bad in ({'maxGapMs': 300001}, {'cadenceMs': 0}, {'imageId': None}, {'schema': True}):
            with self.subTest(bad=bad):
                with self.assertRaises(EvidenceError):
                    verify({**manifest, **bad}, trace)

    def test_cli_reports_only_continuity_and_redacts_rejected_documents(self):
        manifest, trace = synthetic()
        with tempfile.TemporaryDirectory() as tmp:
            expect = Path(tmp) / 'expected.json'
            samples = Path(tmp) / 'trace.json'
            expect.write_text(json.dumps(manifest))
            samples.write_text(json.dumps(trace))
            cmd = [sys.executable, '-B', str(Path(__file__).with_name('verify_soak_evidence.py')),
                   '--expected', str(expect), '--trace', str(samples)]
            normal = subprocess.run(cmd, capture_output=True, text=True, timeout=4)
            self.assertEqual((normal.returncode, normal.stderr), (0, ''))
            self.assertEqual(json.loads(normal.stdout)['growth'], 'not-assessed')
            samples.write_text('invalid-private-test-marker')
            rejected = subprocess.run(cmd, capture_output=True, text=True, timeout=4)
            self.assertEqual((rejected.returncode, rejected.stdout, rejected.stderr),
                             (1, '', 'soak_input_invalid\n'))

    def test_closed_json_and_bounded_file_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            item = base / 'selected.json'
            item.write_text('{"a":1,"a":2}')
            with self.assertRaises(EvidenceError):
                read_json(item, 64)
            item.write_text('{"a":NaN}')
            with self.assertRaises(EvidenceError):
                read_json(item, 64)
            item.write_text(json.dumps({'a': 1}))
            self.assertEqual(read_json(item, 64), {'a': 1})
            with self.assertRaises(EvidenceError):
                read_json(item, 4)
            alias = base / 'alias.json'
            alias.symlink_to(item)
            with self.assertRaises(EvidenceError):
                read_json(alias, 64)


if __name__ == '__main__':
    unittest.main()
