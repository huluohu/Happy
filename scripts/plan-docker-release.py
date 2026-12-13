"""Verify the exact tracked Docker build context and print argv; never run Docker."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile

ARCHES = ('amd64', 'arm64')
LFS_POINTER = b'version https://git-lfs.github.com/spec/v1'
ARCHIVE = ('git', '--no-replace-objects', '-c', 'tar.umask=0022', 'archive', '--format=tar')


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def git(checkout, *args):
    return subprocess.run(['git', '--no-replace-objects', *args], cwd=checkout,
                          capture_output=True, check=True, timeout=30).stdout


def tracked(checkout, revision):
    entries = {}
    for line in git(checkout, 'ls-tree', '--full-tree', '-r', '-z', revision).split(b'\0'):
        if not line:
            continue
        header, path = line.split(b'\t', 1)
        mode, kind, object_id = header.split()
        require(mode != b'160000', 'source context contains an unresolved submodule')
        require(kind == b'blob' and mode in (b'100644', b'100755'),
                'source context contains a nonregular Git entry')
        entries[path.decode('utf-8')] = (int(mode, 8) & 0o777, object_id.decode('ascii'))
    require({'Dockerfile', '.dockerignore'} <= set(entries),
            'source context requires the standard Dockerfile and .dockerignore')
    return entries


class HashingReader:
    def __init__(self, raw):
        self.raw = raw
        self.digest = hashlib.sha256()

    def read(self, n):
        data = self.raw.read(n)
        self.digest.update(data)
        return data


def inspect_entries(archive, entries, *, native=None):
    seen = set()
    seen_dirs = set()
    directories = {str(d) for path in entries for d in Path(path).parents if d != Path('.')}
    dockerfile_hash = hashlib.sha256()
    for member in archive:
        name = member.name
        if member.isdir():
            require(name in directories and name not in seen_dirs, 'archive contains an unexpected directory')
            seen_dirs.add(name)
            continue
        if native is not None and name == native:
            # The caller separately verifies uniqueness, ELF architecture and the full SHA-256.
            continue
        require(member.isreg() and not member.issparse() and name in entries and name not in seen,
                'archive contains an unexpected or duplicate entry')
        mode, object_id = entries[name]
        require(member.mode & 0o7777 == mode, 'archive changed tracked file mode')
        blob = hashlib.sha1(b'blob ' + str(member.size).encode() + b'\0',
                             usedforsecurity=False)
        with archive.extractfile(member) as file:
            first = True
            while data := file.read(65536):
                if first:
                    require(data.split(b'\n', 1)[0].rstrip(b'\r') != LFS_POINTER,
                            'source archive contains an unresolved Git LFS pointer')
                    first = False
                blob.update(data)
                if name == 'Dockerfile':
                    dockerfile_hash.update(data)
        require(blob.hexdigest() == object_id, 'archive transformed a tracked Git blob')
        seen.add(name)
    require(seen == set(entries), 'archive omitted tracked source; check Git attributes')
    return dockerfile_hash.hexdigest()


def inspect_archive(checkout, archive_argv, entries):
    process = subprocess.Popen(archive_argv, cwd=checkout, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL)
    try:
        with process.stdout:
            reader = HashingReader(process.stdout)
            with tarfile.open(fileobj=reader, mode='r|') as archive:
                dockerfile = inspect_entries(archive, entries)
            while reader.read(65536):
                pass
        require(process.wait(timeout=5) == 0, 'Git did not finish writing the source archive')
        return dockerfile, reader.digest.hexdigest()
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def plan(checkout, revision, repo):
    require(re.fullmatch(r'[a-f0-9]{40}', revision), 'revision must be a full Git commit SHA')
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*', repo),
            'invalid GitHub owner/repository')
    source = 'https://github.com/' + repo
    origin = git(checkout, 'remote', 'get-url', 'origin').decode().strip()
    allowed = {source, source + '.git', 'git@github.com:' + repo,
               'git@github.com:' + repo + '.git', 'ssh://git@github.com/' + repo,
               'ssh://git@github.com/' + repo + '.git'}
    require(origin in allowed, 'checkout origin does not match the intended GitHub source')
    resolved = git(checkout, 'rev-parse', '--verify', revision + '^{commit}').decode().strip()
    require(resolved == revision, 'revision does not identify the exact commit')
    # This checkout may have advanced since the selected release commit.
    # Bind the source-only --load builds to the same epoch as native exports.
    stamp = git(checkout, 'show', '-s', '--no-notes', '--no-show-signature', '--format=%ct', revision).strip()
    require(stamp.isdigit() and int(stamp) < (1 << 33), 'invalid Docker source epoch')
    epoch = int(stamp)
    archive_argv = [*ARCHIVE, revision]
    dockerfile_hash, archive_hash = inspect_archive(
        checkout, archive_argv, tracked(checkout, revision))
    builds = {
        arch: ['docker', 'buildx', 'build', '--file', 'Dockerfile',
               '--platform', 'linux/' + arch, '--label',
               'org.opencontainers.image.revision=' + revision, '--label',
               'org.opencontainers.image.source=' + source,
               '--build-arg', 'SOURCE_DATE_EPOCH=' + str(epoch),
               '--iidfile', 'happy-image-' + arch + '.iid',
               '--tag', 'happy-docker-check:' + arch, '--load', '-']
        for arch in ARCHES
    }
    return {'status': 'source-plan-only', 'revision': revision, 'source': source,
            'source_date_epoch': epoch,
            'dockerfile_sha256': dockerfile_hash, 'source_archive_sha256': archive_hash,
            'source_archive_argv': archive_argv, 'builds': builds}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--checkout', required=True, type=Path)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--repository', required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(plan(args.checkout, args.revision, args.repository), sort_keys=True))
    except (OSError, ValueError, subprocess.SubprocessError, tarfile.TarError) as error:
        parser.exit(1, f'Docker release source preflight failed: {type(error).__name__}: {error}\n')


if __name__ == '__main__':
    main()
