"""Exercise the real pairing gates without compiling programs or starting any service."""
import contextlib
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
fixtures = runpy.run_path(str(HERE/'test-build-managed-stcp-cohort.py'))
spec = importlib.util.spec_from_file_location('paired', HERE/'build-linux-stcp-pair.py')
paired = importlib.util.module_from_spec(spec)
spec.loader.exec_module(paired)


@unittest.skipUnless(sys.platform == 'linux', 'requires renameat2')
class Pair(unittest.TestCase):
    def setUp(self):
        fixture = self.f = fixtures['Cohort']()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        fixture.stage_script()
        self.root = fixture.checkout
        self.dest = fixture.dest
        self.packages = self.root/'bin/packages'
        self.version = '0.0.1'
        self.args = ['--source-commit', fixture.commit, '--source-tree', 'c'*40,
                     '--version', self.version, '--frp-zip', str(fixture.root/'frp.zip'),
                     '--output', str(self.dest)]
        self.identity = dict(sourceCommit=fixture.commit, sourceTree='c'*40, sourceDateEpoch=10)
        self.mode = ''
        self.steps = []
        self.native = paired.native
        (self.root/'.go-version').write_text('1.27.4\n')
        targets = self.native['archive_names'](self.version, linux_only=True)
        self.portable, self.bundles = targets
        self.evidence = self.native['evidence_dir'](self.root, self.version)
        self.products = {}

    def run_tool(self, args, **kwargs):
        if args[0] == 'npm':
            self.f.npm(args, **kwargs)
            dist = self.f.web
            (dist/'assets').mkdir()
            (dist/'assets/app.js').write_text('fixture')
            (dist/'assets/app.css').write_text('fixture')
            (dist/'index.html').write_text('<div id="app"></div><script type="module" src="/assets/app.js"></script>'
                                           '<link rel="stylesheet" href="/assets/app.css">')
            return
        self.assertEqual(args, ['sh', 'scripts/package.sh', '--linux-only', self.version])
        self.assertEqual(kwargs['cwd'], self.root)
        self.assertTrue(kwargs['check'])
        self.steps.append('native')
        self.evidence.mkdir(parents=True)
        (self.root/'bin/native-helper').mkdir()
        web = self.native['web_entry_snapshot'](self.root)
        for i, arch in enumerate(('amd64', 'arm64')):
            program = self.packages/self.portable[i][:-7]/'happy'
            program.parent.mkdir()
            fixtures['fixture_program'](program, arch)
            product = self.native['digest'](program)
            self.products[arch] = product
            (self.root/f'bin/native-helper/happy-native-{self.version}-linux-{arch}').write_bytes(b'helper')
            record = dict(format='happy-native-build-verification-v2', kind='product',
                          scope='compile-and-metadata-only', **self.identity, path=str(program),
                          command=['sh', 'scripts/go.sh', 'build', '-trimpath', '-buildvcs=true',
                                   '-ldflags', '-s -w', '-o', str(program), './cmd/happy'],
                          environment=self.native['target_environment']('linux', arch), exit=0,
                          sha256=product, size=program.stat().st_size, goVersion='go1.27.4',
                          buildSettings={'arch':arch}, webDistSHA256=web)
            if i == 1:
                if self.mode == 'wrong-web':
                    record['webDistSHA256'] = '1'*64
                if self.mode == 'v1':
                    record['format'] = 'happy-native-build-verification-v1'
                    del record['webDistSHA256']
                if self.mode == 'wrong-command':
                    record['command'][1] = 'unapproved.sh'
                if self.mode == 'wrong-ELF':
                    program.write_bytes(b'replaced')
                if self.mode == 'wrong-tree':
                    record['sourceTree'] = 'd'*40
            (self.evidence/(arch+'-product.json')).write_text(json.dumps(record))
            for role in ('inventory', 'helper'):
                (self.evidence/(arch+'-'+role+'.json')).write_bytes(b'{}')
            (self.packages/self.portable[i]).write_text('portable '+arch)
            (self.packages/self.bundles[i]).write_text('native '+arch)
            if self.mode == 'partial':
                raise subprocess.CalledProcessError(1, args)
        self.native['write_checksums'](self.root, self.version, linux_only=True)

    def output(self, args, **kwargs):
        if args[0] == 'go' and args[1] == 'env':
            return b'go1.27.4\n'
        if 'scripts/verify-packages.py' not in args:
            return self.f.git(args, **kwargs)
        self.assertEqual(args[-3:], ['--native-handoff', '--linux-only', self.version])
        self.steps.append('readback')
        rows = [dict(arch=a, bundle=name, bundleSHA256=self.native['digest'](self.packages/name),
                     helperSHA256=sha256(b'helper').hexdigest()) for a,name in zip(('amd64','arm64'), self.bundles)]
        service = next(self.dest.parent.glob('.happy-pair-*/service'))
        if self.mode == 'addon-drift':
            (service/'arm64/happy').write_bytes(b'replaced')
        if self.mode == 'checker-drift':
            (service/'build-managed-stcp.py').write_text('replaced')
        if self.mode == 'client-drift':
            (service/'frpc-amd64.tar').write_text('replaced')
        if self.mode == 'occupied':
            self.dest.mkdir()
            (self.dest/'theirs').write_text('retain')
        if self.mode == 'node-drift':
            self.f.bad = 'node'
        if self.mode == 'source-drift':
            self.f.bad = 'dirty'
        if self.mode == 'dist-drift':
            (self.f.web/'app.js').write_text('different')
        if self.mode == 'record-drift':
            (self.evidence/'amd64-product.json').write_bytes(b'{}')
        if self.mode == 'archive-drift':
            (self.packages/self.portable[1]).write_text('changed')
        if self.mode == 'bad-readback':
            rows.reverse()
        return json.dumps(dict(format='happy-native-review-v1', approved=False,
            sourceCommit=self.f.commit, sourceTree='c'*40, artifacts=rows)).encode()

    def invoke(self):
        def metadata(program, system, arch, identity, role):
            self.assertEqual((system, identity, role), ('linux', self.identity, 'product'))
            return 'go1.27.4', {'arch':arch}
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(paired, 'ROOT', self.root))
            stack.enter_context(patch.dict(paired.cohort['assemble'].__globals__, {
                'ROOT':self.root, 'build_pair':self.f.build, 'HELPER_DEPS_SHA256':fixtures['FIXTURE_PIN']}))
            stack.enter_context(patch.dict(self.native['verified_program'].__globals__, {
                'ROOT': self.root, 'build_metadata':metadata}))
            stack.enter_context(patch.dict(self.native, {'source_identity':lambda *a: self.identity}))
            stack.enter_context(patch.object(subprocess, 'run', self.run_tool))
            stack.enter_context(patch.object(subprocess, 'check_output', self.output))
            paired.main(self.args)

    def test_complete_pair(self):
        self.invoke()
        self.assertEqual(self.steps, ['native', 'readback'])
        self.assertEqual(self.f.tools.count('build'), 1)
        self.assertEqual(self.f.calls, ['amd64','arm64'])
        self.assertEqual(set(p.name for p in self.dest.iterdir()), {'pairing.json','service'})
        result = json.loads((self.dest/'pairing.json').read_bytes())
        self.assertIs(result['approved'], False)
        self.assertEqual(result['sourceTree'], self.identity['sourceTree'])
        self.assertEqual(result['webDistSHA256'], self.native['web_entry_snapshot'](self.root))
        self.assertEqual(result['cohortSHA256'], self.native['digest'](self.dest/'service/cohort.json'))
        for arch in self.products:
            self.assertEqual(result['products'][arch]['sha256'], self.products[arch])
            self.assertEqual(result['products'][arch]['verificationSHA256'],
                             self.native['digest'](self.evidence/(arch+'-product.json')))
        self.assertEqual(set(result['archives']), set(self.portable+self.bundles))
        self.assertNotIn(str(self.root), json.dumps(result))

    def clients(self):
        archives = [self.f.root/arch for arch in ('amd64', 'arm64')]
        for path in archives:
            path.write_bytes(path.name.encode())
        self.args += ['--frpc-archives', *map(str, archives)]
        def members(arch, raw):
            self.assertEqual(arch.encode(), raw)
            return dict(frpc=raw, frps=b'not included', LICENSE=b'license')
        pins = {path.name:(sha256(path.read_bytes()).hexdigest(),) for path in archives}
        return patch.dict(paired.cohort['supplement'], dict(PINS=pins, checked_members=members))

    def test_separate_matching_clients(self):
        with self.clients():
            self.invoke()
        service = self.dest/'service'
        record = json.loads((service/'cohort.json').read_bytes())
        for arch in ('amd64', 'arm64'):
            self.assertEqual(record['clientSupplements'][arch]['sha256'],
                             self.native['digest'](service/f'frpc-{arch}.tar'))
            self.assertFalse((service/arch/'frpc').exists())

    def test_client_changed_after_native_build(self):
        self.mode = 'client-drift'
        with self.clients(), self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(len(self.products), 2)
        self.assertFalse(self.dest.exists())

    def test_reject_unreviewed_source_tree(self):
        self.args[3] = 'd'*40
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(self.f.tools, [])
        self.assertFalse(self.dest.exists())

    def test_reject_existing_output(self):
        self.dest.mkdir()
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(self.f.calls, [])
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_occupied_before_any_build(self):
        for member in ('packages/SHA256SUMS.linux', 'packages/'+self.bundles[0],
                       'packages/native-evidence/old.json', 'native-helper/old'):
            path = self.root/'bin'/member
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(b'keep')
            with self.assertRaises(ValueError):
                self.invoke()
            self.assertEqual(path.read_bytes(), b'keep')
            path.unlink()
        self.assertFalse(self.dest.exists())
        self.assertEqual(self.steps, [])
        self.assertEqual(self.f.tools, [])

    def test_partial_kept_without_pair(self):
        self.mode = 'partial'
        with self.assertRaises(subprocess.CalledProcessError):
            self.invoke()
        self.assertEqual((self.packages/self.bundles[0]).read_text(), 'native amd64')
        self.assertFalse(self.dest.exists())

    def test_competing_output_kept(self):
        self.mode = 'occupied'
        with self.assertRaises(FileExistsError):
            self.invoke()
        self.assertEqual((self.dest/'theirs').read_text(), 'retain')
        self.assertFalse((self.dest/'pairing.json').exists())


def rejected(mode):
    def test(self):
        self.mode = mode
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertEqual(len(self.products), 2)
        self.assertFalse(self.dest.exists())
    return test


for case in ('v1','wrong-web','wrong-ELF','wrong-tree','source-drift','node-drift','dist-drift',
             'record-drift','archive-drift','bad-readback','wrong-command','addon-drift','checker-drift'):
    setattr(Pair, 'test_reject_'+case.replace('-', '_'), rejected(case))

if __name__ == '__main__':
    unittest.main()
