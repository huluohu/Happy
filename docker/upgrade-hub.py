#!/usr/bin/env python3
"""Upgrade a reviewed Docker Hub split installation. No pull, rebuild, retag or automatic retry."""
import argparse
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys

review = runpy.run_path(str(Path(__file__).with_name('review-hub-update.py')))
st, hub, ca, need = (review[key] for key in ('st', 'hub', 'ca', 'need'))


def frozen_hub_model(model):
    """Limit stdin replay to the self-contained canonical split-storage shape."""
    need(set(model) == {'name', 'services', 'volumes', 'networks'}
         and set(model['services']) == {'happy'}, 'unexpected_frozen_hub_model')
    service = model['services']['happy']
    need(set(service) <= {'cap_drop', 'command', 'entrypoint', 'healthcheck', 'image', 'init',
                          'logging', 'mem_limit', 'networks', 'pids_limit', 'platform', 'ports',
                          'pull_policy', 'read_only', 'restart', 'security_opt', 'stop_grace_period',
                          'tmpfs', 'user', 'volumes'}, 'frozen_hub_model_has_external_input')
    logging = service.get('logging', {})
    network = model['networks']['happy_storage_management']
    need(set(logging) <= {'driver', 'options'}
         and logging.get('driver', 'json-file') == 'json-file'
         and set(logging.get('options', {})) <= {'max-size', 'max-file'}
         and set(network) <= {'name', 'ipam'}
         and set(network.get('ipam', {})) <= {'config'}
         and len(service['volumes']) == 2
         and set(service['volumes'][1]) <= {'type', 'source', 'target', 'bind', 'read_only'}
         and set(service['volumes'][1].get('bind', {})) <= {'create_host_path', 'propagation'},
         'frozen_hub_model_has_external_input')

    payload = st['record_bytes'](model)
    # The Hub upgrader already rejects dollar signs in its storage and
    # project paths. Do not inherit an extra interpolation dialect from a
    # user-edited model; both config and create receive closed literal input.
    need(0 < len(payload) <= 65536 and b'$' not in payload, 'unverified_frozen_hub_model')
    return payload


class HubPins:
    """Bind the cold-upgrade transaction to the exact live observations, never a saved review."""

    def __init__(self, args, execute):
        self.args, self.execute = args, execute
        binding = {}
        review['review'](args.source_container, args.project, args.arch, args.storage_dir, args.private_dir,
                         args.source, args.target, execute, binding=binding)
        self.docker = binding['docker']
        self.before, self.observe, self.local = binding['before'], binding['observe'], binding['local']
        self.receipt, self.verifier = binding['receipt'], binding['verifier']
        self.old, self.new = ids = self.before[:2]
        self.source = args.project, args.storage_dir, self.old
        self.choices = dict(zip(ids, binding['choices']))
        self.items = dict(zip(ids, (args.source, args.target)))
        self.refs = {iid: item[0] for iid, item in self.items.items()}
        self.descriptors = dict(zip(ids, self.before[-2:]))
        self.recovery = {}
        for name, iid in zip(('source', 'target'), ids):
            chain = self.descriptors[iid]
            self.recovery[name] = self.refs[iid]
            self.recovery[name + 'Descriptor'] = chain[1] if chain else None
        self.next = review['successor'](args.private_dir, args.project, args.target[0])
        self.inputs = ca['inputs'](self.next, True).split()
        self.saved = ca['snapshot'](self.receipt)
        self.engine = self.before[3].split()[1].rsplit(':', 1)[0]
        self.generation = self.before[3].split()[3]
        _, self.port, self.subnet, _, _ = st['topology'](self.before[2], args.source_container, 'running')

    def image_info(self, iid):
        need(self.local(self.items[iid]) == (iid, self.descriptors[iid]), 'hub_image_changed')
        return iid, self.args.arch

    def check_model(self, model, iid):
        expected = self.before[7]
        service = {**expected['services']['happy'], 'image': self.refs[iid]}
        need(model == {**expected, 'services': {'happy': service}}, 'hub_model_changed')

    def create_frozen(self, model, env, *, apply=True):
        self.check_model(model, self.new)
        normal, settings = self.choices[self.new]
        expected_path = Path(__file__).resolve().parents[1] / 'docker-compose.yml'
        project = self.args.project
        need(normal == ['compose', '-p', project, '-f', str(expected_path)]
             and all(env.get(k) == v for k, v in settings.items()), 'hub_compose_context_changed')
        frozen = frozen_hub_model(model)
        compose = [*self.docker, 'compose', '--project-directory', str(expected_path.parent),
                   '-p', project, '-f', '-']
        environment = dict(env)
        result = self.execute([*compose, 'config', '--format', 'json'], environment, 15, input_bytes=frozen)
        hub['render'](result, project, self.args.storage_dir, self.refs[self.new], self.args.arch)
        need(st['PAIR'].read_json(result) == model, 'frozen_hub_model_changed')
        if not apply:
            return None
        return self.execute([*compose, 'create', '--no-build', '--pull', 'never', '--force-recreate', 'happy'],
                            environment, 75, input_bytes=frozen)

    def check_container(self, live, iid, app, media):
        review['check_specs'](live, app, media)
        key = 'source' if iid == self.old else 'target'
        need(st['hub_matches']({'hub': self.recovery}, key, live), 'hub_container_changed')

    def verify_owner(self, cid, iid, *, registration=None):
        args = self.args
        _, env = st['docker_connection'](self.execute)
        proof, stamp = self.before[3:5]
        root = proof.split()[2].split(':', 1)[1]
        network = args.project + '_happy_storage_management'
        expected_network = self.before[2]['NetworkSettings']['Networks'][network]['NetworkID']

        def call(*op, timeout=15, **limits):
            return self.execute([*self.docker, *op], env, timeout, **limits)

        def verify(roots):
            live = st['singular'](call('container', 'inspect', cid))
            _, _, _, app, media = st['topology'](live, cid, 'running')
            self.check_container(live, iid, app, media)
            need(live['Image'] == iid and roots == self.before[6]
                 and live['NetworkSettings']['Networks'][network]['NetworkID'] == expected_network
                 and st['upgrade_volume_generation'](call, app, args.project) == self.generation
                 and ca['snapshot'](self.receipt) == self.saved
                 and ca['inputs'](self.next, True).split() == self.inputs, 'hub_installation_changed')
            need(call('container', 'exec', cid, '/bin/sh', '-c', self.verifier, '--', 'verify-next',
                      *self.inputs, stamp, root) == b'', 'original_tls_not_confirmed')
            if registration is not None:
                need(st['running_storage_registration'](call, cid) == registration, 'target_registration_changed')

        service = self.engine, args.project, args.storage_dir, self.port, self.subnet
        result = st['check_owner_status'](cid, iid, execute=self.execute,
                                          installation=dict(service=service, verify_roots_and_tls=verify))
        need(result['status'] == 'owner_enrolled_login_not_checked', 'owner_not_enrolled')

    def before_stop(self, roots, engine, started, generation):
        need(roots == self.before[6] and engine == self.engine and generation == self.generation
             and started == self.before[2]['State']['StartedAt'], 'hub_source_changed')
        self.verify_owner(self.args.source_container, self.old)
        need(self.observe() == self.before, 'hub_source_changed')

    def finish(self, cid, registration):
        # TLS and owner status can both be valid after the original file
        # library has been re-enrolled. Bind both sides of the owner check
        # to the registration already matched by the archived app data.
        self.verify_owner(cid, self.new, registration=registration)
        args = self.args
        token = args.target[0].split(':')[-1]
        key, root = hub['fresh']['media_selection'](args.storage_dir, self.new, token)
        proof = f'{self.docker[-1]} {self.engine}:{key} {args.project}:{root} {self.generation}'
        # Write a distinct next-hop receipt; retain the initial receipt for recovery.
        ca['receipt']('save', self.next, proof, self.before[4], args.project, self.new,
                      token, args.storage_dir, *self.inputs)


def open_private_directory(path):
    # Traverse every component with no-follow, then retain the exact directory
    # for all receipt and TLS reads. A canonical path alone is not a read anchor.
    need(path.is_absolute() and path.parts[0] == '/' and len(path.parts) > 1
         and '..' not in path.parts, 'unexpected_hub_private_directory')
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open('/', flags)
    try:
        for name in path.parts[1:]:
            child = os.open(name, flags, dir_fd=directory)
            os.close(directory)
            directory = child
        info = os.fstat(directory)
        need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
             'unexpected_hub_private_directory')
        return directory
    except BaseException:
        os.close(directory)
        raise


def verify_successor(plan, cid, private, arch, *, execute, original_registration):
    """Verify the live Hub installation, or also its existing successor, without writes."""
    directory = open_private_directory(private)
    try:
        identity = os.fstat(directory)

        def recheck():
            current = open_private_directory(private)
            try:
                need(os.path.samestat(identity, os.fstat(current)), 'hub_private_directory_changed')
            finally:
                os.close(current)

        return _verify_successor(plan, cid, private, arch, directory, recheck, execute, original_registration)
    finally:
        os.close(directory)


def _verify_successor(plan, cid, private, arch, directory, recheck, execute, original_registration):
    docker, env = st['docker_connection'](execute)

    def call(*op, timeout=15, **limits):
        return execute([*docker, *op], env, timeout, **limits)

    project, image = plan['project'], plan['image']
    media = plan['media']['Source']
    source, target = (plan['hub'][role] for role in ('source', 'target'))
    for ref in (source, target):
        hub['selection'](ref, arch, project, media)
    need(source != target and source.split('@')[0] == target.split('@')[0]
         and not any(st['overlap'](private, plan[k]['Source']) for k in ('app', 'media')),
         'unexpected_hub_recovery')
    earlier = review['successor'](private, project, source)
    following = review['successor'](private, project, target)

    def source_receipt():
        recheck()
        try:
            os.stat(earlier.name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            return private / ('.happy-hub-initial-' + project + '.json')
        return earlier

    previous = source_receipt()

    def snapshots():
        need(source_receipt() == previous, 'hub_source_receipt_selection_changed')
        records = tuple(ca['snapshot'](p, directory=directory) for p in (previous, following))
        need(source_receipt() == previous, 'hub_source_receipt_selection_changed')
        return records

    saved = snapshots()
    need(saved[0] is not None, 'hub_source_receipt_missing')
    inputs = ca['inputs'](previous, False, directory=directory).split()
    verifier = Path(__file__).with_name('inspect-initial-tls.sh').read_text()

    def receipt_proof(path, ref, iid, generation):
        token = ref.split(':')[-1]
        key, root = hub['fresh']['media_selection'](media, iid, token)
        expected = f"{docker[-1]} {plan['engine']}:{key} {project}:{root} {generation}"
        proof, stamp = ca['receipt']('read', path, '', '', project, iid, token, media, *inputs,
                                    directory=directory).rsplit(' ', 1)
        need(proof == expected, 'hub_receipt_installation_changed')
        return stamp, root

    def checked(roots):
        recheck()
        live = st['singular'](call('container', 'inspect', cid))
        _, _, _, app, files = st['topology'](live, cid, 'running')
        review['check_specs'](live, app, files)
        need(st['hub_matches'](plan, 'target', live) and live['Image'] == image
             and app == plan['app'] and files == plan['media']
             and roots == tuple(tuple(plan[key]) for key in ('applicationIdentity', 'storageIdentity')),
             'hub_recovery_roots_changed')
        manifest = plan['hub']['targetDescriptor']
        if manifest is not None:
            bound = manifest['platform']
            need((bound['os'], bound['architecture']) == ('linux', arch), 'wrong_platform_target')
        platform = ('--platform', 'linux/' + arch) if manifest is not None else ()
        raw = call('image', 'inspect', *platform, '--format', review['IMAGE_FIELDS'], target)
        need(0 < len(raw) <= 1 << 20, 'unexpected_image')
        row = st['PAIR'].read_json(raw)
        need(type(row) is list and len(row) == 10 and row[-1] == manifest, 'wrong_platform_target')
        loaded = hub['loaded'](json.dumps(row[:-1], allow_nan=False), target, arch, row[-3])
        if manifest is not None:
            review['descriptor'](manifest, 'manifest', loaded)
            need(image == target.split('@')[1], 'unexpected_index_target')
        else:
            need(loaded == image, 'unexpected_image')
        generation = st['upgrade_volume_generation'](call, app, project)
        recheck()
        stamp, root = receipt_proof(previous, source, plan['originalImage'], generation)
        # A present but invalid, unsafe, disappearing, or changed successor
        # must never be treated like a consistently unobserved successor.
        if saved[1] is not None:
            new_stamp, _ = receipt_proof(following, target, image, generation)
            need(stamp == new_stamp, 'hub_successor_tls_changed')
        need(ca['inputs'](previous, False, directory=directory).split() == inputs
             and snapshots() == saved, 'hub_receipt_changed')
        need(call('container', 'exec', cid, '/bin/sh', '-c', verifier, '--', 'verify-next',
                  *inputs, stamp, root) == b'', 'original_tls_not_confirmed')
        need(st['running_storage_registration'](call, cid) == original_registration,
             'original_storage_registration_unconfirmed')

    live = st['singular'](call('container', 'inspect', cid))
    _, port, subnet, _, _ = st['topology'](live, cid, 'running')
    service = plan['engine'], project, media, port, subnet
    owner = st['check_owner_status'](cid, image, execute=execute, installation={
        'service': service, 'verify_roots_and_tls': checked,
    })
    need(owner['status'] == 'owner_enrolled_login_not_checked' and snapshots() == saved
         and ca['inputs'](previous, False, directory=directory).split() == inputs
         and snapshots() == saved, 'hub_receipt_unverified')
    return 'successor_verified' if saved[1] is not None else 'running_installation_verified'


def upgrade(args, *, execute=st['run']):
    pins = HubPins(args, execute)
    args.image = pins.new
    args.resume_on_backup_refusal = False
    return st['upgrade'](args, execute=execute, hub=pins)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ('source-container', 'project', 'arch', 'storage-dir', 'private-parent'):
        parser.add_argument('--' + key, required=True)
    parser.add_argument('--private-dir', type=Path, required=True)
    for key in ('source', 'target'):
        parser.add_argument('--' + key, nargs=3, metavar=('INDEX', 'VERSION', 'COMMIT'), required=True)
    parser.add_argument('--mounted-catalog-verifier')
    parser.add_argument('--mounted-catalog-verifier-sha256')
    parser.add_argument('--apply', action='store_true', help='Stop, back up and replace after independent compatibility verification')
    args = parser.parse_args()
    try:
        print(json.dumps(upgrade(args)))
    except (OSError, ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError,
            subprocess.SubprocessError):
        if not args.apply:
            sys.exit('Read-only Hub upgrade check failed. Verify both exact images are present locally and '
                     'check the original project, storage path and installation receipt; rerun without --apply.')
        sys.exit('Hub upgrade incomplete. Keep both roots, backup and receipts. Inspect state; do not retry or reinitialize.')


if __name__ == '__main__':
    main()
