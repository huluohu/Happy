#!/usr/bin/env python3
"""Render the reviewed default service for local-image NAS Compose import."""

import argparse
import hashlib
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent.parent
REVIEWED_TEMPLATE = 'd7f156ee759a2a8aa840616c3db24b9cec6c4a0967e08ac329711c335ec925c5'
BUILD = '    build:\n      context: .\n      dockerfile: Dockerfile\n'
PORT = '${HAPPY_PORT:-16666}'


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
    template = raw.decode('utf-8')
    if template.count(BUILD) != 1 or template.count(PORT) != 5:
        parser.error('reviewed default Compose does not match the expected service shape')
    image = (
        f'    image: happy-private:{args.revision}\n'
        '    pull_policy: never\n'
        f'    platform: linux/{args.arch}\n'
    )
    print(template.replace(BUILD, image, 1).replace(PORT, args.port), end='')


if __name__ == '__main__':
    main()
