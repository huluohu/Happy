"""Linux; explicit local OCI image recipe, not a Docker or native release.

Use the same trusted checkout as stage-go-proxy, with its private absolute
proxy directory and independently approved SHA256SUMS digest. Under umask 077
and noclobber, using a new private directory outside the checkout:
  python3 -IB scripts/plan-docker-source-go.py context "$REV" > "$OUT/context.tar"
  python3 -IB scripts/plan-docker-source-go.py argv "$REV" "$PROXY" "$SUMS_SHA"
Check both exits. Use a trusted local Buildx builder; do not forward either
input to a remote builder. Review and run the JSON argv separately with
context.tar on stdin and stdout to a NEW pair.oci.tar. Discard failed outputs.
See verify-docker-source-go.py for read-only intake of both platforms.
Only Go is isolated. Base images, npm and pinned FRP keep their usual policy.
"""
import hashlib
import io
import json
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PLAN = runpy.run_path(str(ROOT / 'scripts/plan-docker-release.py'))
require = PLAN['require']
NAME = 'HappySourceGo.Dockerfile'
PINS = {
    'Dockerfile': '13c7a763b0a7a312f04ed0605acd851578e84f28c84150561d203a274efcb5b5',
    'docker/source-go.Dockerfile.inc': '88f48b3e71de9bb84741626efaae484f508ee27a63bf250a156ed52cde9843ad',
}


def recipe(base, isolated):
    for data, pin in zip((base, isolated), PINS.values(), strict=True):
        require(hashlib.sha256(data).hexdigest() == pin, 'unexpected source recipe')
    frontend = base.split(b'FROM toolchain AS source-product\n')[0]
    core = base.split(b' AS core\n')[1].split(b'# Explicit BuildKit export only.')[0]
    runtime = base[base.index(b'FROM debian:'):]
    # No native stages, selectable product, or v2 reports on this route.
    return (frontend.removeprefix(b'ARG HAPPY_PRODUCT_STAGE=source-product\n')
            + isolated[isolated.index(b'FROM scratch AS happy-go-input'):isolated.index(b'FROM scratch AS source-go-binary')]
            + b'FROM source-go-compile AS source-product\n'
              b'RUN --network=none install -D -m 0755 /build/bin/happy /out/happy\n'
              b'COPY --from=frontend /build/web/node_modules/vue/LICENSE /out/Vue-MIT.txt\n\n'
              b'FROM source-product AS core\n' + core + runtime)


def declarations(root, revision, data):
    # Bind the declarations to the archived context, not a second invocation
    # that prints argv. They are NOT a Go VCS stamp or builder attestation.
    tree = PLAN['git'](root, 'rev-parse', '--verify', revision + '^{tree}').strip().decode('ascii')
    require(re.fullmatch('[0-9a-f]{40}', tree), 'expected source tree')
    return {'org.opencontainers.image.revision': revision, 'happy.source.tree': tree,
            'happy.source.unlabelled-recipe-sha256': hashlib.sha256(data).hexdigest()}


def prepare(root, revision):
    require(re.fullmatch('[0-9a-f]{40}', revision) and
            PLAN['git'](root, 'rev-parse', '--verify', 'HEAD^{commit}') == revision.encode() + b'\n',
            'expected the reviewed checkout')
    entries = PLAN['tracked'](root, revision)
    require(NAME not in entries and NAME + '.dockerignore' not in entries,
            'generated recipe path occupied')

    def blob(name):
        return PLAN['git'](root, 'cat-file', 'blob', entries[name][1])

    data = recipe(*(blob(name) for name in PINS))
    hashes = [hashlib.sha256(blob(name)).hexdigest() for name in ('go.mod', 'go.sum')]
    labels = declarations(root, revision, data)
    data += b'\n' + ''.join(f'LABEL {k}={v}\n' for k, v in labels.items()).encode('ascii')
    return entries, data, hashes, labels


def append_recipe(entries, data, stream):
    stream.seek(0)
    with tarfile.open(fileobj=stream, mode='a:') as archive:
        member = tarfile.TarInfo(NAME)
        member.size = len(data)
        member.mode = 0o644
        archive.addfile(member, io.BytesIO(data))
    digest = hashlib.sha1(b'blob %d\0' % len(data) + data, usedforsecurity=False).hexdigest()
    stream.seek(0)
    with tarfile.open(fileobj=stream, mode='r:') as archive:
        PLAN['inspect_entries'](archive, {**entries, NAME: (0o644, digest)})
    stream.seek(0)


def argv(hashes, proxy, pin):
    require(re.fullmatch(r'/[A-Za-z0-9._/-]+', proxy) and not
            {'', '.', '..'}.intersection(proxy[1:].split('/')), 'absolute private proxy directory required')
    require(re.fullmatch('[0-9a-f]{64}', pin) and pin != '0'*64, 'expected proxy inventory pin')
    return ['docker', 'buildx', 'build', '--file', NAME, '--platform', 'linux/amd64,linux/arm64',
            '--build-context', 'happy-go-input=' + proxy,
            '--build-arg', 'HAPPY_GO_MOD_SHA256=' + hashes[0],
            '--build-arg', 'HAPPY_GO_SUM_SHA256=' + hashes[1],
            '--build-arg', 'HAPPY_GO_SUMS_SHA256=' + pin,
            '--output', 'type=oci,dest=-', '-']


def main(args):
    require((len(args) == 2 and args[0] == 'context') or
            (len(args) == 4 and args[0] == 'argv'), __doc__)
    revision = args[1]
    entries, data, hashes, _ = prepare(ROOT, revision)
    if args[0] == 'argv':
        print(json.dumps(argv(hashes, *args[2:])))
        return
    require(not sys.stdout.isatty(), 'redirect the tar context to a new private file')
    with tempfile.TemporaryFile() as stream:
        subprocess.run([*PLAN['ARCHIVE'], revision], cwd=ROOT, check=True, stdout=stream)
        append_recipe(entries, data, stream)
        shutil.copyfileobj(stream, sys.stdout.buffer)


if __name__ == '__main__':
    try:
        main(sys.argv[1:])
    except (KeyError, ValueError, OSError, subprocess.CalledProcessError, tarfile.TarError) as exc:
        sys.exit(str(exc))
