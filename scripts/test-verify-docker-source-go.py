"""Read synthetic OCI tar bytes; no Engine, builds or external inputs."""
import gzip
import hashlib
import io
import json
from pathlib import Path
import runpy
import tarfile
import tempfile
import unittest

tool = runpy.run_path(str(Path(__file__).with_name('verify-docker-source-go.py')))
labels = {'org.opencontainers.image.revision': 'a'*40, 'happy.source.tree': 'b'*40,
          'happy.source.unlabelled-recipe-sha256': 'c'*64}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(data):
    return json.dumps(data).encode()


def tar(files, mode=0o644):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w:') as archive:
        for name, data in files:
            member = tarfile.TarInfo(name)
            member.mode = mode
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return stream.getvalue()


def fixture(fault='', *, attachments=False, wrapped=True, interleaved=False):
    files = {'oci-layout': b'{"imageLayoutVersion":"1.0.0"}'}
    rows, pins = [], {}

    def desc(kind, raw):
        files['blobs/sha256/' + sha(raw)] = raw
        return dict(mediaType=kind, size=len(raw), digest='sha256:'+sha(raw))

    for arch, machine in [('amd64', 62), ('arm64', 183)]:
        if arch == 'arm64' and fault == 'elf':
            machine = 62
        elf = b'\x7fELF\x02\x01' + bytes(12) + machine.to_bytes(2, 'little') + arch.encode()
        pins[arch] = sha(elf)
        layer = tar([('usr/local/bin/happy', elf)], mode=0o755)
        bad = arch == 'arm64'
        config = dict(User='10001:10001', WorkingDir='/var/lib/happy', StopSignal='SIGTERM',
                      Entrypoint=['/usr/local/bin/happy'], Healthcheck={'Test':['CMD','/usr/local/bin/happy','-healthcheck']},
                      Cmd=['-data','/var/lib/happy','-listen','127.0.0.1:16666','-container-bind','0.0.0.0:16666',
                           '-password-policy','/var/lib/happy/password-policy.json'], Labels=labels.copy())
        if bad and fault in labels:
            config['Labels'][fault] = 'wrong'
        if bad and fault == 'user':
            config['User'] = '0'
        cfg = dict(config=config, os='linux', architecture=arch,
                   rootfs=dict(type='layers', diff_ids=['sha256:'+('f'*64 if bad and fault=='diff' else sha(layer))]))
        wire = desc(tool['LAYER']+'+gzip', gzip.compress(layer, mtime=0))
        image = dict(schemaVersion=2, config=desc(tool['CONFIG'], encoded(cfg)), layers=[wire])
        row = desc(tool['MANIFEST'], encoded(image))
        row['platform'] = dict(os='linux', architecture='amd64' if fault=='duplicate' else arch)
        rows.append(row)
    if attachments:
        for target in rows[:2]:
            att = dict(schemaVersion=2, layers=[desc('application/vnd.in-toto+json', b'{}')])
            if target is rows[0]:
                att['config'] = desc(tool['CONFIG'], encoded(dict(architecture='unknown', os='unknown')))
            else:
                att['artifactType'] = 'application/vnd.docker.attestation.manifest.v1+json'
                att['subject'] = target
                att['config'] = dict(desc('application/vnd.oci.empty.v1+json', b'{}'), data='e30=')
            entry = desc(tool['MANIFEST'], encoded(att))
            entry['platform'] = dict(os='unknown', architecture='unknown')
            entry['annotations'] = {'vnd.docker.reference.type':'attestation-manifest',
                                    'vnd.docker.reference.digest':'wrong' if fault=='subject' else target['digest']}
            rows.append(entry)
    if interleaved:
        assert attachments and len(rows) == 4
        rows[:] = [rows[2], rows[1], rows[3], rows[0]]
    index = encoded(dict(schemaVersion=2, manifests=rows))
    files['index.json'] = encoded(dict(schemaVersion=2, manifests=[desc(tool['INDEX'], index)])) if wrapped else index
    if fault == 'digest':
        files['blobs/sha256/'+rows[0]['digest'][7:]] = b' '*rows[0]['size']
    if fault == 'extra':
        desc('unattached', b'stray')
    if fault == 'path':
        files['other'] = b'other'
    return tar(files.items()), pins


class Receipt(unittest.TestCase):
    def test_direct_wrapped_and_attachments(self):
        for wrapped in (True, False):
            for attachments in (True, False):
                raw, pins = fixture(wrapped=wrapped, attachments=attachments)
                with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
                    tool['check'](archive, labels, pins)

    def test_metadata_order_does_not_choose_runnable_platforms(self):
        for wrapped in (True, False):
            raw, pins = fixture(attachments=True, wrapped=wrapped, interleaved=True)
            with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
                tool['check'](archive, labels, pins)

    def test_pair_disagreement(self):
        for fault in (*labels, 'elf', 'user', 'diff', 'duplicate', 'subject', 'digest', 'extra', 'path'):
            with self.subTest(fault=fault):
                raw, pins = fixture(fault, attachments=True)
                with tarfile.open(fileobj=io.BytesIO(raw)) as archive, self.assertRaises(ValueError):
                    tool['check'](archive, labels, pins)

    def test_approved_archive_and_independent_elf_pins(self):
        raw, pins = fixture()
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder).resolve()/'pair.tar'
            path.write_bytes(raw)
            tool['verify'](path, sha(raw), labels, pins)
            for digest, pair in [('d'*64, pins), (sha(raw), dict(pins, arm64='f'*64))]:
                with self.assertRaises(ValueError):
                    tool['verify'](path, digest, labels, pair)
            path.write_bytes(raw + b'not a single tar')
            with self.assertRaises(ValueError):
                tool['verify'](path, sha(path.read_bytes()), labels, pins)


if __name__ == '__main__':
    unittest.main()
