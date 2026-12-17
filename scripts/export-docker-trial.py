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
integrity, not publisher authenticity. Then, in a dedicated shell on your own Docker host, run both blocks in
that same shell. The selected Docker context must point to the supported
local Linux Unix socket, not a remote Engine. Leave DOCKER_HOST and
DOCKER_CONTEXT unset.

```sh
unset trial_loaded_socket &&
[ -z "${{DOCKER_HOST-}}${{DOCKER_CONTEXT-}}" ] &&
trial_socket="$(docker context inspect --format '{{{{.Endpoints.docker.Host}}}}')" &&
{{ [ "$trial_socket" = "unix:///var/run/docker.sock" ] || [ "$trial_socket" = "unix:///run/user/$(id -u)/docker.sock" ]; }} &&
sha256sum -c SHA256SUMS &&
DOCKER_HOST="$trial_socket" docker image load --input happy-image.tar &&
loaded_image="$(DOCKER_HOST="$trial_socket" docker image inspect --format '{{{{.Id}}}} {{{{.Os}}}}/{{{{.Architecture}}}}' {expected_id})" &&
[ "$loaded_image" = "{expected_id} {platform}" ] &&
trial_loaded_socket="$trial_socket"
```

In that same shell, change to the root of the complete local source checkout
for the SAME revision. Choose a new, unused project name before running this block. The
installer previews and then recreates that check before creating a fresh
default deployment. It won't adopt a project or app volume that already exists.

```sh
trial_project=happy-trial
[ -z "${{DOCKER_HOST-}}${{DOCKER_CONTEXT-}}" ] &&
[ "$(git rev-parse --verify HEAD)" = "{args.revision}" ] &&
[ -d docker ] && [ ! -L docker ] &&
(
  for trial_source in docker/compose/source.yml docker/install-local.py docker/local-image-pin.py docker/verify-restore-mount.py; do
    [ -f "$trial_source" ] && [ ! -L "$trial_source" ] &&
    trial_actual="$(git hash-object --no-filters -- "$trial_source")" &&
    trial_expected="$(git rev-parse --verify "HEAD:$trial_source")" &&
    [ "$trial_actual" = "$trial_expected" ] || exit 1
  done
) &&
trial_socket="$(docker context inspect --format '{{{{.Endpoints.docker.Host}}}}')" &&
{{ [ "$trial_socket" = "unix:///var/run/docker.sock" ] || [ "$trial_socket" = "unix:///run/user/$(id -u)/docker.sock" ]; }} &&
[ "$trial_socket" = "${{trial_loaded_socket-}}" ] &&
trial_image="$(DOCKER_HOST="$trial_socket" docker image inspect --format '{{{{.Id}}}} {{{{.Os}}}}/{{{{.Architecture}}}}' {expected_id})" &&
[ "$trial_image" = "{expected_id} {platform}" ] &&
unset COMPOSE_PROFILES COMPOSE_ENV_FILES COMPOSE_PATH_SEPARATOR &&
export HAPPY_COMPOSE_MODE=happy-loopback-template HAPPY_PORT=16666 COMPOSE_DISABLE_ENV_FILE=1 &&
DOCKER_HOST="$trial_socket" python3 docker/install-local.py --project "$trial_project" --port 16666 --image "{expected_id}" &&
DOCKER_HOST="$trial_socket" python3 docker/install-local.py --project "$trial_project" --port 16666 --image "{expected_id}" --apply &&
export COMPOSE_PROJECT_NAME="$trial_project" COMPOSE_FILE="docker/compose/source.yml:docker-compose.local-${{trial_project}}.yml"
```

Stop on any error. If apply was interrupted, inspect the saved installation
receipt before retrying; do not switch project names or reuse an existing
volume to get around a refusal. The installer writes the immutable local
image override; keep the exported Compose settings in this dedicated shell.
Prefix each later Docker/Compose command with `DOCKER_HOST="$trial_loaded_socket"`
to keep it on this Engine. Do not export either Docker variable. For
`docker/install-local.py --check-owner-status` or `--check-owner-login`, leave
both Docker variables unset and first check that the selected local context
still resolves to the same socket. Use the same project, port and full image ID.
Don't use a second project or run installer apply again for the first-owner step.

The fresh default deployment publishes management only on host 127.0.0.1.
It has the app data volume, not an optional user-files bind or ingress
profile. Keep the same directory, project and volume. Follow this checkout's
docs/docker.md for the LOCAL controlling-terminal first-owner ceremony
with a legitimately sourced 0600 password-policy.json. A fresh started
container is not yet enrolled. Never send secrets to chat, delete
identity/schema markers, or run down -v to reset existing data.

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
