"""Read one approved tar from plan-docker-source-go.py. Never unpack or load it.

  python3 -IB scripts/verify-docker-source-go.py REV /private/pair.oci.tar TAR_SHA AMD64_ELF_SHA ARM64_ELF_SHA

Independently approve all three hashes, not values selected by this archive.
Only matches declared source against the reviewed checkout, image structure,
startup settings and final Happy bytes. Not VCS, signature, FRP, execution or
builder verification. BuildKit attestation attachments are opaque, not trusted.
"""
import hashlib
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import tarfile
import zlib

HERE = Path(__file__).resolve().parent
PLAN = runpy.run_path(str(HERE / 'plan-docker-source-go.py'))
IMAGE = runpy.run_path(str(HERE / 'verify-nas-image.py'))
COHORT = runpy.run_path(str(HERE / 'verify-platform-cohort.py'))
need = IMAGE['require']
OCI = IMAGE['OCI']
INDEX, MANIFEST, CONFIG, LAYER = [OCI + suffix for suffix in
    ('index.v1+json', 'manifest.v1+json', 'config.v1+json', 'layer.v1.tar')]


def check(archive, labels, pins):
    members = {}
    used = set()
    for member in archive:
        name = IMAGE['member_path'](member.name)
        need(name not in members and len(members) < IMAGE['MAX_MEMBERS'], 'unexpected archive inventory')
        if member.isdir():
            need(name in ('blobs', 'blobs/sha256') and not member.size, 'unexpected directory')
            used.add(name)
        else:
            need(member.isreg() and not member.issparse() and 0 < member.size <= IMAGE['MAX_LAYER_BYTES']
                 and (name in ('index.json', 'oci-layout') or re.fullmatch('blobs/sha256/[0-9a-f]{64}', name)),
                 'unexpected member')
        members[name] = member

    def descriptor(row, *kinds):
        need(isinstance(row, dict) and row.get('mediaType') in kinds and
             not {'urls', 'data'}.intersection(row) and type(row.get('size')) is int and
             re.fullmatch(IMAGE['IMAGE_ID'], row['digest']), 'invalid descriptor')
        name = 'blobs/sha256/' + row['digest'][7:]
        need(members[name].size == row['size'], 'descriptor size mismatch')
        used.add(name)
        return members[name]

    def read(member):
        need(member.size <= IMAGE['MAX_METADATA_BYTES'], 'oversized metadata')
        used.add(member.name)
        with archive.extractfile(member) as stream:
            data = stream.read()
        if member.name.startswith('blobs/'):
            need(hashlib.sha256(data).hexdigest() == member.name.split('/')[-1], 'metadata digest mismatch')
        obj = IMAGE['json_object'](data)
        need(isinstance(obj, dict), 'expected object')
        return obj

    def document(member, kind):
        obj = read(member)
        need(type(obj.get('schemaVersion')) is int and obj['schemaVersion'] == 2 and
             obj.get('mediaType', kind) == kind, 'unexpected image type')
        return obj

    def index(member):
        rows = document(member, INDEX)['manifests']
        need(isinstance(rows, list) and 0 < len(rows) <= 4, 'expected a pair')
        return rows

    need(read(members['oci-layout']) == {'imageLayoutVersion': '1.0.0'}, 'expected OCI layout')
    rows = index(members['index.json'])
    if len(rows) == 1:
        need('platform' not in rows[0], 'platform-specific wrapper')
        rows = index(descriptor(rows[0], INDEX))
    seen, images, attachments = set(), set(), set()
    # Validate runnable manifests before checking the metadata that names them.
    # An OCI index may interleave these entries; order does not grant trust.
    metadata_platform = {'os': 'unknown', 'architecture': 'unknown'}
    for row in sorted(rows, key=lambda entry: entry['platform'] == metadata_platform):
        platform = row['platform']
        arch = platform['architecture']
        manifest = document(descriptor(row, MANIFEST), MANIFEST)
        layers = manifest['layers']
        need(isinstance(layers, list) and 0 < len(layers) <= 128, 'bad layer count')
        if platform == metadata_platform:
            # BuildKit can append one non-runnable attestation per target.
            annotations = row['annotations']
            target = annotations['vnd.docker.reference.digest']
            need(target in images and target not in attachments and
                 annotations['vnd.docker.reference.type'] == 'attestation-manifest', 'unbound attachment')
            attachments.add(target)
            cfg = manifest['config']
            if 'artifactType' in manifest:
                need(manifest['artifactType'] == 'application/vnd.docker.attestation.manifest.v1+json'
                     and manifest['subject']['digest'] == target, 'wrong attachment subject')
                descriptor(manifest['subject'], MANIFEST)
                empty = {'mediaType': 'application/vnd.oci.empty.v1+json', 'size': 2,
                         'digest': 'sha256:' + hashlib.sha256(b'{}').hexdigest()}
                need(cfg in (empty, dict(empty, data='e30=')), 'wrong empty config')
                if 'data' not in cfg or 'blobs/sha256/' + empty['digest'][7:] in members:
                    need(read(descriptor(empty, empty['mediaType'])) == {}, 'wrong config')
            else:
                obj = read(descriptor(cfg, CONFIG))
                need(obj.get('architecture') == obj.get('os') == 'unknown' and 'subject' not in manifest,
                     'unexpected attachment config')
            for item in layers:
                member = descriptor(item, 'application/vnd.in-toto+json')
                need(member.size <= 80 << 20, 'attachment too large')
                with archive.extractfile(member) as stream:
                    need(hashlib.file_digest(stream, 'sha256').hexdigest() == item['digest'][7:], 'attachment digest')
            continue

        need(arch in pins and arch not in seen and platform.get('os') == 'linux'
             and 'vnd.docker.reference.type' not in row.get('annotations', {})
             and platform.get('variant', '') in (('', 'v8') if arch == 'arm64' else ('', 'v1'))
             and not {'subject', 'artifactType'}.intersection(manifest), 'wrong platform or image')
        seen.add(arch)
        images.add(row['digest'])
        obj = read(descriptor(manifest['config'], CONFIG))
        need(obj.get('architecture') == arch and obj.get('os') == 'linux'
             and obj.get('variant', '') in (('', 'v8') if arch == 'arm64' else ('', 'v1')), 'wrong config platform')
        config = obj['config']
        COHORT['verify_docker_startup'](config)
        need(all(config['Labels'].get(k) == v for k, v in labels.items()), 'source declarations differ')
        root = obj['rootfs']
        ids = root['diff_ids']
        need(root.get('type') == 'layers' and isinstance(ids, list) and len(ids) == len(layers), 'layer mismatch')
        total = 0
        for item, diff in zip(layers, ids):
            member = descriptor(item, LAYER, LAYER + '+gzip')
            with archive.extractfile(member) as stream:
                need((stream.read(2) == b'\x1f\x8b') == item['mediaType'].endswith('+gzip'), 'layer compression')
            before = total
            total = IMAGE['verify_layer'](archive, member, diff, total)
        need(total - before <= 128 << 20, 'oversized final layer')
        mode = 'r:gz' if item['mediaType'].endswith('+gzip') else 'r:'
        with archive.extractfile(member) as stream, tarfile.open(fileobj=stream, mode=mode) as top:
            COHORT['binary'](top, 'usr/local/bin/happy', arch, pins[arch], docker_executable=True)
            for child in top:
                need(child.name == 'usr/local/bin/happy' or
                     (child.isdir() and child.name in ('usr', 'usr/local', 'usr/local/bin')), 'wrong final layer')
    need(seen == {'amd64', 'arm64'} and used == members.keys(), 'incomplete pair or unreferenced blobs')


def verify(path, digest, labels, pins):
    need(path.is_absolute() and path.resolve(strict=True) == path, 'expected canonical path')
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= IMAGE['MAX_ARCHIVE_BYTES'], 'invalid tar')
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), 'rb') as stream:
        need(os.path.samestat(before, os.fstat(stream.fileno())) and
             hashlib.file_digest(stream, 'sha256').hexdigest() == digest, 'archive pin differs')
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode='r:') as archive:
            check(archive, labels, pins)
            stream.seek(archive.offset)
            need(stream.read(1024) == bytes(1024) and not any(any(b) for b in iter(lambda: stream.read(65536), b'')),
                 'unexpected trailing data')
        after = path.lstat()
        need(path.resolve(strict=True) == path and os.path.samestat(before, after) and
             before.st_ctime_ns == after.st_ctime_ns, 'archive changed')


def main(args):
    need(len(args) == 5, __doc__)
    revision, path, digest, amd, arm = args
    need(all(re.fullmatch(IMAGE['HEX64'], v) and v != '0'*64 for v in (digest, amd, arm))
         and amd != arm, 'three independent pins required')
    labels = PLAN['prepare'](HERE.parent, revision)[3]
    verify(Path(path), digest, labels, {'amd64': amd, 'arm64': arm})
    print('source declarations and both approved OCI payloads matched (not execution or signature verification)')


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (KeyError, TypeError, ValueError, AttributeError, OSError, EOFError, tarfile.TarError,
            subprocess.CalledProcessError, zlib.error, RecursionError):
        sys.exit('unconfirmed source OCI pair; check independent pins, Git revision and archive structure')
