#!/usr/bin/env python3
"""Export two local Docker archives using the Linux programs produced by package.sh."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PLANNER = runpy.run_path(str(ROOT / 'scripts/plan-docker-release.py'))
NATIVE = runpy.run_path(str(ROOT / 'scripts/native-packages.py'))
COHORT = runpy.run_path(str(ROOT / 'scripts/verify-platform-cohort.py'))
require = PLANNER['require']


def write_context(root, revision, arch, product, context):
    prefix = 'docker/happy-native/' + arch + '/'
    subprocess.run([*PLANNER['ARCHIVE'], '--prefix=' + prefix, '--add-file=' + product['path'],
                    '--prefix=', revision], cwd=root, stdout=context, check=True)
    context.seek(0)
    with tarfile.open(fileobj=context, mode='r:') as archive:
        extra = [m for m in archive if m.name.startswith('docker/happy-native/')]
        require(len(extra) == 1, 'unexpected native payload in context')
        COHORT['binary'](archive, prefix + 'happy', arch, product['sha256'])
    context.seek(0)


def build_argv(revision, source, arch, product):
    return ['docker', 'buildx', 'build', '--file', 'Dockerfile', '--platform', 'linux/' + arch,
            '--label', 'org.opencontainers.image.revision=' + revision,
            '--label', 'org.opencontainers.image.source=' + source,
            '--build-arg', 'HAPPY_PRODUCT_STAGE=native-product',
            '--build-arg', 'HAPPY_NATIVE_SHA256=' + product['sha256'],
            '--output', 'type=docker,dest=-', '-']


def build(version, revision, repository):
    source = NATIVE['source_identity'](ROOT)
    require(source['sourceCommit'] == revision, 'checkout must match the requested revision')
    plan = PLANNER['plan'](ROOT, revision, repository)
    # Validate BOTH build records, ELF machines, Go targets and VCS stamps before invoking Buildx.
    products = {arch: NATIVE['verified_program'](ROOT, version, arch, 'product', source)
                for arch in PLANNER['ARCHES']}
    output = ROOT / 'bin/packages' / ('happy-docker-' + version)
    output.mkdir(mode=0o700)
    rows = []
    for arch, product in products.items():
        path = output / ('happy-linux-' + arch + '.tar')
        with tempfile.TemporaryFile() as context:
            write_context(ROOT, revision, arch, product, context)
            with path.open('xb') as dest:
                subprocess.run(build_argv(revision, plan['source'], arch, product),
                               cwd=ROOT, stdin=context, stdout=dest, check=True)
        row = dict(platform='docker', architecture=arch, path=str(path), sha256=COHORT['sha'](path))
        COHORT['artifact'](row, revision, source['sourceTree'], product['sha256'], None)
        rows.append(row)
    require(NATIVE['source_identity'](ROOT) == source, 'source changed during distribution build')
    result = dict(source=revision, tree=source['sourceTree'], artifacts=rows,
                  binaries={arch: p['sha256'] for arch, p in products.items()})
    with (output / 'docker-pair.json').open('x') as receipt:
        json.dump(result, receipt, sort_keys=True)
    return result


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument('--version', required=True)
    p.add_argument('--revision', required=True)
    p.add_argument('--repository', required=True)
    args = p.parse_args()
    try:
        print(json.dumps(build(args.version, args.revision, args.repository), sort_keys=True))
    except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as e:
        p.exit(1, f'Native Docker export failed: {e}\n')
