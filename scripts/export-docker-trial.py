"""Export one already-tested local image; no container or instance-state export."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

SUPPORTED_ARCHITECTURES = ('amd64', 'arm64')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def inspect_image(reference, arch, expected_id, revision, repository):
    result = subprocess.run(['docker', 'image', 'inspect', reference],
                            check=True, capture_output=True, timeout=60)
    images = json.loads(result.stdout)
    require(isinstance(images, list) and len(images) == 1, 'expected exactly one image')
    image = images[0]
    require(image['Id'] == expected_id, 'tested image ID changed')
    require(image['Os'] == 'linux' and image['Architecture'] == arch, 'unexpected platform')
    labels = image['Config']['Labels']
    require(labels['org.opencontainers.image.revision'] == revision, 'image revision mismatch')
    require(labels['org.opencontainers.image.source'] == 'https://github.com/' + repository,
            'image source mismatch')


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def export(args):
    require(args.arch in SUPPORTED_ARCHITECTURES, 'unsupported image architecture')
    reference = 'happy-docker-check:' + args.arch
    platform = 'linux/' + args.arch
    require(re.fullmatch(r'[a-f0-9]{40}', args.revision), 'revision must be a full commit SHA')
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*',
                         args.repository), 'invalid GitHub repository')
    for value in (args.run_id, args.run_attempt):
        require(re.fullmatch(r'[1-9][0-9]*', value), 'run ID/attempt must be positive integers')
    require(not args.image_id_file.is_symlink() and args.image_id_file.is_file(),
            'tested image ID file must be regular, not a symlink')
    expected_id = args.image_id_file.read_text().strip()
    require(re.fullmatch(r'sha256:[a-f0-9]{64}', expected_id), 'invalid tested image ID')
    output = args.output.absolute()
    require('..' not in output.parts, 'output must not traverse parent directories')
    require(not any(p.is_symlink() for p in (output, *output.parents)),
            'output path must not contain symlinks')
    # Exclusive creation rejects ANY existing directory/file, even an empty one.
    # Only this newly created directory is ours to remove on failure.
    output.mkdir(mode=0o700)
    try:
        inspect_image(reference, args.arch, expected_id, args.revision, args.repository)
        archive = output / 'happy-image.tar'
        subprocess.run(['docker', 'image', 'save', '--output', str(archive), expected_id],
                       check=True, capture_output=True, timeout=600)
        require(not archive.is_symlink() and archive.is_file() and archive.stat().st_size > 0,
                'Docker did not produce a nonempty regular archive')
        inspect_image(reference, args.arch, expected_id, args.revision, args.repository)
        archive_hash = digest(archive)
        # Rechecking the local tag cannot establish what the save wrote. Check
        # the saved config ID, platform, revision, and every layer before
        # producing a handoff manifest or load instructions.
        verifier = Path(__file__).with_name('verify-nas-image.py')
        verified = subprocess.run(
            [sys.executable, '-B', str(verifier), '--archive', str(archive),
             '--sha256', archive_hash, '--image-id', expected_id,
             '--revision', args.revision, '--arch', args.arch],
            capture_output=True, timeout=900)
        require(verified.returncode == 0, 'saved image archive failed verification')
        require(json.loads(verified.stdout)['repo_tags'] == [],
                'trial archive must not contain tags that docker load could replace')
        run_url = (f'https://github.com/{args.repository}/actions/runs/{args.run_id}'
                   f'/attempts/{args.run_attempt}')
        load = f'''# Happy private trial image: loading instructions

Source: {args.repository} at {args.revision}
CI run: {run_url}
Expected image ID: {expected_id} ({platform})

This is an image-only export, not target-device acceptance or a full-module release.
CI must pass its inherited gates before export. Inspect the linked run yourself.
No enrolled identity, password, volume, test policy or instance data is included.
One-day retention; repository/Actions access controls apply, not encryption.

In the extracted artifact directory, first compare manifest.json source revision,
repository and run URL against the intended trusted CI run. SHA256SUMS checks
integrity, not publisher authenticity. Then, on your own Docker host:

```sh
# On macOS, use shasum -a 256 -c SHA256SUMS as first command, keeping &&.
sha256sum -c SHA256SUMS &&
docker image load --input happy-image.tar &&
loaded_image="$(docker image inspect --format '{{{{.Id}}}} {{{{.Os}}}}/{{{{.Architecture}}}}' {expected_id})" &&
[ "$loaded_image" = "{expected_id} {platform}" ]
```

Use the complete source checkout for the SAME revision above, including its
Docker Compose files and docs/docker.md. Create trial-image.yml there:

```yaml
services:
  happy:
    build: !reset null
    image: "{expected_id}"
    pull_policy: never
    platform: {platform}
```

This override uses the verified immutable image ID directly, not a local
mutable tag. It requires Compose support for `!reset`; stop if Compose rejects
it, rather than removing the build reset. Check the resulting image before
starting:

```sh
trial_image="$(docker image inspect --format '{{{{.Id}}}} {{{{.Os}}}}/{{{{.Architecture}}}}' {expected_id})" &&
[ "$trial_image" = "{expected_id} {platform}" ] &&
# Keep this override active for ALL later Compose commands in docs/docker.md.
# Re-export it when opening another shell in the same source directory.
export COMPOSE_FILE=docker-compose.yml:trial-image.yml &&
resolved_image="$(docker compose config --images)" &&
[ "$resolved_image" = "{expected_id}" ] &&
docker compose up -d --no-build --pull never --wait
```

Stop on any error or ID mismatch. This default preview publishes management
only on host 127.0.0.1; no optional business-ingress profile is enabled here.
Keep the same Compose directory/project/volume. Do not use down -v or delete
identity/schema markers to reset existing data. A fresh volume is still
unregistered: follow that revision's docs/docker.md for the LOCAL bootstrap
and explicit first-owner ceremony. Prepare your own 0600 owner-input.json and
legitimately sourced password-policy.json locally; no test password list or
bootstrap token is a formal enrolled account. Never send secrets to chat.

Native host ({platform}), NAS, cgroups, the target volume and GUI still need
separate verification. Historical Docker evidence does not qualify this image.
'''
        (output / 'LOAD.md').write_text(load)
        manifest = {
            'format_version': 1,
            'source_repository': args.repository,
            'source_revision': args.revision,
            'ci_run_id': args.run_id,
            'ci_run_attempt': args.run_attempt,
            'ci_run_url': run_url,
            'tested_image_reference': reference,
            'image_id': expected_id,
            'platform': platform,
            'archive_file': archive.name,
            'archive_sha256': archive_hash,
            'archive_bytes': archive.stat().st_size,
            'qualification': 'Image export only; see CI run gates. Not target-device acceptance.',
        }
        (output / 'manifest.json').write_text(json.dumps(manifest, indent=2, sort_keys=True) + '\n')
        names = ('happy-image.tar', 'manifest.json', 'LOAD.md')
        (output / 'SHA256SUMS').write_text(''.join(f'{digest(output / name)}  {name}\n' for name in names))
        for path in output.iterdir():
            path.chmod(0o600)
    except BaseException:
        shutil.rmtree(output)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--image-id-file', type=Path, required=True)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--arch', choices=SUPPORTED_ARCHITECTURES, default='amd64',
                        help='exact candidate architecture; defaults to amd64')
    parser.add_argument('--repository', required=True)
    parser.add_argument('--run-id', required=True)
    parser.add_argument('--run-attempt', required=True)
    args = parser.parse_args()
    try:
        export(args)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f'image export failed: {type(error).__name__}: {error}\n')


if __name__ == '__main__':
    main()
