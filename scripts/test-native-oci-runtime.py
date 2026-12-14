"""In-memory native runtime plan: no registry, binary execution or image output."""
import hashlib
import io
import json
import tarfile
import unittest
from unittest.mock import patch

import native_oci_runtime as runtime


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def notice_pin(notices):
    values = {name: digest(data) for name, data in notices.items()}
    return digest(json.dumps(values, separators=(',', ':'), sort_keys=True).encode())


def archive(arch, fault=''):
    path = 'frp_0.72.0_linux_' + arch
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w:gz') as tar:
        root = tarfile.TarInfo(path)
        root.type = tarfile.DIRTYPE
        tar.addfile(root)
        names = ['frpc', 'frps', 'LICENSE', 'frpc.toml', 'frps.toml']
        if fault == 'missing':
            names.remove('frps')
        if fault == 'duplicate':
            names.append('frpc')
        if fault == 'unexpected':
            names.append('../other')
        for name in names:
            info = tarfile.TarInfo(path + '/' + name)
            data = (name + ':' + arch).encode()
            if name == 'frpc' and fault in ('link', 'empty'):
                if fault == 'link':
                    info.type = tarfile.SYMTYPE
                    info.linkname = 'frps'
                data = b''
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return stream.getvalue()


class RuntimePlan(unittest.TestCase):
    def setUp(self):
        self.assets = {'etc/ssl/certs/ca-certificates.crt': b'ca',
                       'usr/share/doc/ca-certificates/copyright': b'copyright', 'usr/local/go/LICENSE': b'Go'}
        self.notices = {
            'THIRD_PARTY_NOTICES.md': b'notices',
            'docs/terminal/xterm-LICENSE.txt': b'xterm',
            'docs/reference/licenses/runtime/test@v1/LICENSE': b'runtime',
            'docs/reference/licenses/runtime/inventory.json': b'{}',
            'web/public/brand/licenses/Noto.txt': b'font',
            'web/public/licenses/ip2region-MIT.md': b'ip',
            'web/public/licenses/Vue-MIT.txt': b'Vue',
        }
        self.dirs = frozenset(('etc', 'usr', 'usr/local', 'usr/local/bin', 'usr/local/libexec',
                               'usr/share', 'usr/share/doc', 'var', 'var/lib'))
        self.inputs = dict(recipe=b'recipe', installer=b'installer', arch='amd64', assets=self.assets,
                           frp_archive=archive('amd64'), notices=self.notices, base_dirs=self.dirs)
        self.enterContext(patch.multiple(runtime, RECIPE=digest(b'recipe'), INSTALLER=digest(b'installer'),
                                         NOTICES=notice_pin(self.notices),
                                         TOOLCHAIN={name: digest(b) for name, b in self.assets.items()},
                                         FRP={'amd64': digest(self.inputs['frp_archive']),
                                              'arm64': digest(archive('arm64'))}))

    def plan(self, **overrides):
        return runtime.runtime_entries(**(self.inputs | overrides))

    def test_exact_files_and_owners(self):
        for arch in ('amd64', 'arm64'):
            raw = archive(arch)
            with patch.dict(runtime.FRP, {arch: digest(raw)}):
                entries = self.plan(arch=arch, frp_archive=raw)
            by_name = {e.path: e for e in entries}
            self.assertEqual(list(by_name), sorted(e.path for e in entries))
            self.assertTrue(by_name.keys().isdisjoint(self.dirs))
            self.assertNotIn('usr/local/bin/happy', by_name)
            doc = 'usr/share/doc/happy/'
            lic = doc + 'licenses/'
            expected = {'etc/ssl/certs/ca-certificates.crt': b'ca', lic+'Go-BSD.txt': b'Go',
                        lic+'ca-certificates-copyright.txt': b'copyright', lic+'Vue-MIT.txt': b'Vue',
                        lic+'xterm-MIT.txt': b'xterm', lic+'ip2region-MIT.md': b'ip',
                        lic+'brand/Noto.txt': b'font', lic+'frp-Apache-2.0.txt': ('LICENSE:'+arch).encode(),
                        lic+'go/runtime/test@v1/LICENSE': b'runtime', lic+'go/runtime/inventory.json': b'{}',
                        doc+'THIRD_PARTY_NOTICES.md': b'notices'}
            binaries = {'usr/local/libexec/happy/'+tool for tool in ('frpc', 'frps')}
            for name in binaries:
                data = (name.rsplit('/', 1)[1]+':'+arch).encode()
                expected[name] = data
                expected[name+'.sha256'] = (digest(data)+'\n').encode()
            self.assertEqual({e.path: e.data for e in entries if e.data is not None}, expected)
            private = {'var/lib/happy', 'var/lib/happy-storage'}
            self.assertTrue(private <= by_name.keys())
            for e in entries:
                if e.path in private:
                    self.assertEqual((e.uid, e.gid, e.mode, e.data), (10001, 10001, 0o700, None))
                else:
                    mode = 0o755 if e.data is None or e.path in binaries else 0o644
                    self.assertEqual((e.uid, e.gid, e.mode), (0, 0, mode))
                self.assertIn(e.path.rpartition('/')[0], self.dirs | by_name.keys())

    def test_does_not_redeclare_base_directories(self):
        paths = {e.path for e in self.plan() if e.data is None}
        self.assertTrue({'etc/ssl', 'etc/ssl/certs', 'usr/local/libexec/happy'} <= paths)
        self.assertFalse(paths & self.dirs)

    def test_reject_changed_inputs(self):
        for change in (dict(recipe=b'changed'), dict(installer=b'changed'), dict(arch='arm64'),
                       dict(arch='386'), dict(frp_archive=self.inputs['frp_archive']+b'x'),
                       dict(assets=dict(self.assets, extra=b'extra')), dict(assets={}),
                       dict(assets=self.assets | {'usr/local/go/LICENSE': b'wrong'}),
                       dict(notices=dict(self.notices, extra=b'extra')), dict(notices={}),
                       dict(notices=self.notices | {'THIRD_PARTY_NOTICES.md': b'changed'}),
                       dict(base_dirs=self.dirs | {'var/lib/happy'}), dict(base_dirs=self.dirs | {'etc/ssl'}),
                       dict(base_dirs=self.dirs - {'usr'})):
            with self.subTest(changed=list(change)), self.assertRaises(ValueError):
                self.plan(**change)

    def test_archive_roster(self):
        for fault in ('missing', 'duplicate', 'unexpected', 'link', 'empty'):
            raw = archive('amd64', fault)
            with self.subTest(fault=fault), patch.dict(runtime.FRP, amd64=digest(raw)), self.assertRaises(ValueError):
                self.plan(frp_archive=raw)


if __name__ == '__main__':
    unittest.main()
