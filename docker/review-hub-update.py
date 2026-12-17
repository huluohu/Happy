#!/usr/bin/env python3
"""Read-only comparison of a running Hub installation and an already loaded candidate.
Reads Hub manifest metadata; does not rehash locally unpacked configuration.
Never pulls, stops, starts, or authorizes an upgrade.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys

hub = runpy.run_path(str(Path(__file__).with_name('install-hub.py')))
st, ca, need = hub['storage'], hub['ca'], hub['need']
pair = st['PAIR']
# Preserve the narrow owner observation, adding the reference and mount specifications.
FIELDS = st['OWNER_FIELDS'].replace('"Config":{', '"Config":{"Image":{{json .Config.Image}},')

FIELDS = FIELDS.replace('"HostConfig":{', '"HostConfig":{"Mounts":{{json .HostConfig.Mounts}},')


# The raw inspect object omits optional descriptors on classic engines.
IMAGE_FIELDS = hub['FIELDS'][:-1] + ',{{json (index . "Descriptor")}}]'
FIELDS = FIELDS[:-1] + ',"ImageManifestDescriptor":{{json (index . "ImageManifestDescriptor")}}}'


def inspect_record(raw):
    # Unlike unformatted inspect, --format renders the object itself.
    need(0 < len(raw) <= 1 << 20, 'invalid_container_status')
    line = raw.removesuffix(b'\n')
    need(line.startswith(b'{') and line.endswith(b'}') and b'\n' not in line and b'\r' not in line,
         'invalid_container_status')
    live = pair.read_json(line.decode('utf-8'))
    json.dumps(live, allow_nan=False)
    # Engine assembles Mounts from a map. Validate before normalizing only
    # their order; keep every field for the second observation.
    pair.fs_record(live)
    live['Mounts'].sort(key=lambda m: m['Destination'])
    return live


def check_specs(live, app, media):
    # topology() checks resolved roots and rejects VolumeOptions.Subpath.
    # Legacy bind strings may not appear here. Every explicit spec must
    # also identify one of the observed mounts, without duplicate targets.
    seen = set()
    expected = {st['STATE']: ('volume', app['Name']), st['MEDIA']: ('bind', media['Source'])}
    if any(m['Destination'] == '/tmp' for m in live['Mounts']):
        expected['/tmp'] = ('tmpfs', '')
    for spec in live['HostConfig']['Mounts'] or []:
        target = spec['Target']
        need(target not in seen and expected.get(target) == (spec['Type'], spec.get('Source', ''))
             and spec.get('ReadOnly', False) is False, 'unexpected_host_mount')
        seen.add(target)


def version(selection):
    _, tag, revision = selection
    need(re.fullmatch(r'v(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}', tag)
         and len(tag) <= 11 and tag != 'v0.0.0' and re.fullmatch('[a-f0-9]{40}', revision),
         'invalid_release')
    return tuple(map(int, tag[1:].split('.')))


def descriptor(row, kind, digest):
    need(isinstance(row, dict) and row.get('mediaType') == 'application/vnd.oci.image.' + kind + '.v1+json'
         and pair.IMAGES.fullmatch(digest) and row.get('digest') == digest
         and type(row.get('size')) is int and 0 < row['size'] <= 4 << 20, 'unexpected_descriptor')


def compare_index(call, reference, arch, image, observed):
    repo, digest = reference.split('@')

    def read(ref):
        return call('buildx', '--builder', 'default', 'imagetools', 'inspect', '--raw', ref, timeout=120)

    raw = read(reference)
    hub['verify_index'](raw, digest)
    child, = [row for row in pair.read_json(raw)['manifests'] if row['platform']['architecture'] == arch]
    body = read(repo + '@' + child['digest'])
    need(len(body) == child['size'] and 'sha256:' + hashlib.sha256(body).hexdigest() == child['digest'],
         'child_digest_mismatch')
    manifest = pair.read_json(body)
    config = manifest['config']
    need(manifest['schemaVersion'] == 2 and manifest['mediaType'] == child['mediaType']
         and config['mediaType'] == 'application/vnd.oci.image.config.v1+json', 'config_id_not_confirmed')
    if observed is None:
        need(config['digest'] == image, 'config_id_not_confirmed')
        return None

    # The selected manifest commits to a config descriptor, not to the
    # serialization of the partial Config object returned by image inspect.
    index, selected = observed
    need(index['size'] == len(raw) and selected == child, 'platform_descriptor_mismatch')
    descriptor(config, 'config', config['digest'])
    need(config['digest'] not in (digest, child['digest']), 'ambiguous_config')
    return child['digest'], config['digest']


def successor(private, project, reference):
    return private / ('.happy-hub-upgrade-' + project + '-' + reference.split(':')[-1] + '.json')


def review(cid, project, arch, directory, private, source, target, execute=st['run'], *, binding=None):
    choices = [hub['selection'](x[0], arch, project, directory) for x in (source, target)]
    need(pair.IDS.fullmatch(cid) and version(source) < version(target) and source[0] != target[0]
         and source[0].split('@')[0] == target[0].split('@')[0], 'not_a_forward_same_repository_pair')
    need({'DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_CONFIG'}.isdisjoint(os.environ), 'context_override')
    docker, base = st['docker_connection'](execute)
    base = {k: v for k, v in base.items() if not k.startswith(('BUILDX_', 'BUILDKIT_'))}
    receipt = successor(private, project, source[0])
    try:
        receipt.lstat()
    except FileNotFoundError:
        receipt = private / ('.happy-hub-initial-' + project + '.json')
    verifier = Path(__file__).with_name('inspect-initial-tls.sh').read_text()

    def call(*args, env=base, timeout=35):
        return execute([*docker, *args], env, timeout)

    def local(item):
        ref, tag, commit = item

        def inspect(*options):
            raw = call('image', 'inspect', *options, '--format', IMAGE_FIELDS, ref)
            need(0 < len(raw) <= 1 << 20, 'unexpected_image')
            row = pair.read_json(raw)
            need(isinstance(row, list) and len(row) == 10 and row[-2] == commit, 'wrong_release_revision')
            return hub['loaded'](json.dumps(row[:-1], allow_nan=False), ref, arch, tag), row[-1]

        image, index = inspect()
        digest = ref.split('@')[1]
        if index is None:
            need(image != digest, 'missing_index_descriptor')
            return image, None
        # Docker API >= 1.49: Id identifies the target of the query. Only
        # an explicit platform query may select the platform manifest.
        descriptor(index, 'index', digest)
        need(image == digest and 'platform' not in index, 'unexpected_index_target')
        child, selected = inspect('--platform', 'linux/' + arch)
        descriptor(selected, 'manifest', child)
        platform = selected.get('platform')
        need(child != image and isinstance(platform, dict) and platform.get('os') == 'linux'
             and platform.get('architecture') == arch, 'wrong_platform_target')
        return image, (index, selected)

    host = st['host_identity'](directory)

    def observe():
        engine = st['engine_identity'](call)
        (old, current), (new, candidate) = local(source), local(target)
        need((current is None) == (candidate is None), 'mixed_image_stores')
        live = inspect_record(call('container', 'inspect', '--format', FIELDS, cid))
        if current:
            descriptor(live['ImageManifestDescriptor'], 'manifest', current[1]['digest'])
        need(live['ImageManifestDescriptor'] == (current[1] if current else None), 'container_manifest_mismatch')
        name, port, subnet, app, media = st['topology'](live, cid, 'running')
        check_specs(live, app, media)
        cfg = live['Config']
        need(old != new and live['Image'] == old and cfg['Image'] in (source[0], source[0][10:])
             and name == project and media['Source'] == directory, 'unexpected_source')
        st['engine_timestamp'](live['State']['StartedAt'])
        need(not any(st['overlap'](private, m['Source']) for m in (app, media)), 'receipt_overlap')
        generation = st['upgrade_volume_generation'](call, app, project)
        token = source[0].split(':')[-1]
        key, root = hub['fresh']['media_selection'](directory, old, token)
        proof = f'{docker[-1]} {engine}:{key} {project}:{root} {generation}'
        tls, authority = ca['inputs'](receipt, False).split()
        saved, stamp = ca['receipt']('read', receipt, '', '', project, old, token, directory, tls, authority).rsplit(' ', 1)
        need(saved == proof, 'initial_installation_changed')
        network = project + '_happy_storage_management'
        net = st['singular'](call('network', 'inspect', network))
        need(net['Driver'] == 'bridge' and pair.IDS.fullmatch(net['Id'])
             and net['Id'] == live['NetworkSettings']['Networks'][network]['NetworkID']
             and net['Labels']['com.docker.compose.project'] == project
             and net['Labels']['com.docker.compose.network'] == 'happy_storage_management'
             and [c['Subnet'] for c in net['IPAM']['Config']] == [subnet], 'wrong_network')
        models = []
        for (compose, settings), item in zip(choices, (source, target)):
            env = {**base, **settings}
            raw = call(*compose, 'config', '--format', 'json', env=env)
            hub['render'](raw, project, directory, item[0], arch)
            model = pair.read_json(raw)
            st['validate_render'](model, project, port, subnet, directory, cfg['Cmd'], cfg['Healthcheck']['Test'])
            need(call(*compose, 'ps', '--all', '--quiet', 'happy', env=env).decode().splitlines() == [cid],
                 'unexpected_project_container')
            del model['services']['happy']['image']
            models.append(model)
        need(models[0] == models[1], 'deployment_changed')
        peers = st['recovery_peer_snapshot'](call, cid, project, app, media)
        roots = st['observe_live_bind'](call, cid, directory, host)
        # This branch verifies the original root/TLS fingerprint and exits before any receiver.
        need(call('container', 'exec', cid, '/bin/sh', '-c', verifier, '--', 'verify-next',
                  tls, authority, stamp, root) == b'', 'unexpected_verifier_output')
        need(engine == st['engine_identity'](call), 'engine_changed')
        return old, new, live, proof, stamp, peers, roots, models[0], current, candidate

    with st['storage_lock'](directory, host):
        before = observe()
        evidence = {'localConfigRehashed': False} if before[-2] else {}
        for name, item, image, observed in zip(('source', 'target'), (source, target), before[:2], before[-2:]):
            chain = compare_index(call, item[0], arch, image, observed)
            if chain:
                evidence[name + 'Manifest'], evidence[name + 'ConfigDescriptor'] = chain
        if before[-2]:
            # Distinct releases cannot share a config (it contains the version label),
            # nor can an index or manifest double as either config.
            ids = {*before[:2], evidence['sourceManifest'], evidence['targetManifest'],
                   evidence['sourceConfigDescriptor'], evidence['targetConfigDescriptor']}
            need(len(ids) == 6, 'ambiguous_release_chain')
        need(before == observe(), 'observations_changed')
    if binding is not None:
        # Private, in-process observations only. Never accept a JSON review as input.
        binding.update(before=before, observe=observe, local=local, docker=docker,
                       choices=choices, receipt=receipt, verifier=verifier)
    return {'status': 'hub_references_match_only', 'project': project, 'arch': arch,
            'source': source[0], 'sourceID': before[0], 'target': target[0], 'targetID': before[1],
            'upgradeAuthorized': False, **evidence}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ('source-container', 'project', 'arch', 'storage-dir'):
        parser.add_argument('--' + key, required=True)
    parser.add_argument('--private-dir', type=Path, required=True)
    for key in ('source', 'target'):
        parser.add_argument('--' + key, nargs=3, metavar=('INDEX', 'VERSION', 'COMMIT'), required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(review(args.source_container, args.project, args.arch, args.storage_dir,
                                args.private_dir, args.source, args.target)))
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError,
            subprocess.SubprocessError) as exc:
        reason = exc.args[0] if type(exc) is ValueError and exc.args else None
        safe = reason if isinstance(reason, str) and re.fullmatch('[a-z0-9_]+', reason) else 'check_failed'
        sys.exit('Hub comparison refused: ' + safe + '. Keep the original deployment running.')


if __name__ == '__main__':
    main()
