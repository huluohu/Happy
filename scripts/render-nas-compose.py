#!/usr/bin/env python3
"""Render a reviewed local-image NAS Compose service, optionally with separate file storage."""

import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent.parent
REVIEWED_TEMPLATE = 'b4d97eb689c2a7d2f4ddc933e6ad858a894d6f343ed630d888f1761a2ab97d08'
BUILD = '    build:\n      context: .\n      dockerfile: Dockerfile\n'
PORT = '${HAPPY_PORT:-16666}'
LOOPBACK = '  happy-loopback-template: &happy-default\n'
STORAGE = '\n  happy-storage-template:\n'
TEMPLATE_PROFILE = '    profiles: [happy-internal-template]\n'
VOLUME = 'volumes:\n  happy_data:\n'
STORAGE_DIR = '${HAPPY_STORAGE_DIR:-/dev/null}'
SUBNET = '${HAPPY_STORAGE_SUBNET:-172.30.92.0/24}'
MANAGEMENT_NETWORK = '\nnetworks:\n  happy_storage_management:\n    ipam:\n      config:\n        - subnet: ' + SUBNET + '\n'

def flatten_reviewed_loopback(template):
    # The exact source hash is checked by the caller. Keep only the reviewed
    # loopback service and app-state volume, not the template service, its
    # Compose-specific inheritance syntax or the opt-in storage network.
    if (template.count(LOOPBACK) != 1 or template.count(STORAGE) != 1 or
            template.count('\n' + VOLUME + '\nnetworks:\n') != 1):
        return None
    before_storage, _, _ = template.partition(STORAGE)
    _, start, service = before_storage.partition(LOOPBACK)
    profile_build = TEMPLATE_PROFILE + BUILD
    if (not start or not service.startswith(profile_build) or
            service.count(BUILD) != 1 or service.count(PORT) != 5):
        return None
    return service.removeprefix(TEMPLATE_PROFILE)



def storage_path(value, target):
    if len(value.encode('utf-8')) > 512:
        return False
    if target == 'synology':
        # A dedicated child of a DSM share, never the volume or share itself.
        match = re.fullmatch(r'/volume[1-9][0-9]{0,3}/(.+)', value)
        if not match:
            return False
        components = match.group(1).split('/')
        if len(components) < 2:
            return False
        component = r'[\w. -]+'
    else:
        if not value.startswith('/share/'):
            return False
        components = value.removeprefix('/share/').split('/')
        component = r'[A-Za-z0-9._ -]+'
    return all(part == part.strip() and part not in ('.', '..') and
               0 < len(part.encode('utf-8')) <= 255 and
               re.fullmatch(component, part) for part in components)


def fields(body):
    marks = tuple(re.finditer(r'^ {4}([a-z_]+):', body, re.MULTILINE))
    if not marks or marks[0].start() != 0:
        return None
    names = [item[1] for item in marks]
    if len(names) != len(set(names)):
        return None
    ends = [item.start() for item in marks[1:]] + [len(body)]
    return {name: body[mark.start():end].rstrip('\n') + '\n'
            for name, mark, end in zip(names, marks, ends, strict=True)}


def with_storage(template, base, path):
    _, found, template = template.partition(STORAGE)
    override, boundary, network = template.partition('\n' + VOLUME)
    inherits = '    <<: *happy-default\n'
    if not found or not boundary or not override.startswith(inherits) or network != MANAGEMENT_NETWORK:
        return None
    overrides = fields(override.removeprefix(inherits))
    defaults = fields(base)
    if (not defaults or not overrides or
            set(overrides) != {'command', 'volumes', 'networks', 'healthcheck'}):
        return None
    service = ''.join((defaults | overrides).values())
    if service.count(STORAGE_DIR) != 1 or service.count(SUBNET) != 1:
        return None
    return (service.replace(STORAGE_DIR, json.dumps(path)).replace(SUBNET, '172.30.92.0/24'),
            network.replace(SUBNET, '172.30.92.0/24'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--arch', required=True, choices=('amd64', 'arm64'))
    parser.add_argument('--port', default='16666')
    parser.add_argument('--target', choices=('qnap', 'synology'), default='qnap',
                        help='target location conventions; leaves the default Compose file unchanged')
    parser.add_argument('--storage-dir', help='existing dedicated NAS files directory; enables private HTTPS storage')
    args = parser.parse_args()
    if not re.fullmatch(r'[0-9a-f]{40}', args.revision):
        parser.error('revision must be a full lowercase 40-character Git SHA')
    if not re.fullmatch(r'[1-9][0-9]{3,4}', args.port) or not 1024 <= int(args.port) <= 65535:
        parser.error('port must be an integer from 1024 through 65535')
    if args.storage_dir is not None and not storage_path(args.storage_dir, args.target):
        prefix = '/volumeN/shared-folder' if args.target == 'synology' else '/share'
        parser.error(f'storage directory must be a dedicated absolute child of {prefix} with canonical path components')
    try:
        with (ROOT / 'docker/compose/source.yml').open('rb') as source:
            raw = source.read(4097)
    except OSError:
        parser.error('cannot read reviewed default Compose')
    if hashlib.sha256(raw).hexdigest() != REVIEWED_TEMPLATE:
        parser.error('reviewed default Compose changed; review its service before rendering again')
    template = raw.decode('utf-8')
    service = flatten_reviewed_loopback(template)
    if service is None:
        parser.error('reviewed default Compose does not match the expected service shape')
    network = ''
    if args.storage_dir is not None:
        result = with_storage(template, service, args.storage_dir)
        if result is None:
            parser.error('reviewed Compose storage template does not match the expected service shape')
        service, network = result
    image = (
        f'    image: happy-private:{args.revision}\n'
        '    pull_policy: never\n'
        f'    platform: linux/{args.arch}\n'
    )
    service = service.replace(BUILD, image, 1).replace(PORT, args.port)
    print('services:\n  happy:\n' + service + '\n' + VOLUME + network, end='')


if __name__ == '__main__':
    main()
