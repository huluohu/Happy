#!/usr/bin/env python3
"""Render the reviewed default service for local-image NAS Compose import."""

import argparse
import hashlib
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



def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--arch', required=True, choices=('amd64', 'arm64'))
    parser.add_argument('--port', default='16666')
    args = parser.parse_args()
    if not re.fullmatch(r'[0-9a-f]{40}', args.revision):
        parser.error('revision must be a full lowercase 40-character Git SHA')
    if not re.fullmatch(r'[1-9][0-9]{3,4}', args.port) or not 1024 <= int(args.port) <= 65535:
        parser.error('port must be an integer from 1024 through 65535')
    try:
        with (ROOT / 'docker-compose.yml').open('rb') as source:
            raw = source.read(4097)
    except OSError:
        parser.error('cannot read reviewed default Compose')
    if hashlib.sha256(raw).hexdigest() != REVIEWED_TEMPLATE:
        parser.error('reviewed default Compose changed; review its service before rendering again')
    service = flatten_reviewed_loopback(raw.decode('utf-8'))
    if service is None:
        parser.error('reviewed default Compose does not match the expected service shape')
    image = (
        f'    image: happy-private:{args.revision}\n'
        '    pull_policy: never\n'
        f'    platform: linux/{args.arch}\n'
    )
    service = service.replace(BUILD, image, 1).replace(PORT, args.port)
    print('services:\n  happy:\n' + service + '\n' + VOLUME, end='')


if __name__ == '__main__':
    main()
