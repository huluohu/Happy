"""Build the opt-in native Happy/managed-STCP pair from a pinned FRP module zip.

No download, global go.mod edits, default frps override, deployment or signing.
Use --check-inputs to resolve only the patched helper dependency graph.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = 'v0.72.0'
MODULE = 'github.com/fatedier/frp'
ZIP = '52aa3a04666234b1b9f09f98e34be9c5ee6e3b1d4ce5cc40425ef5d2d2df9e43'
PATCH = '6d0fbe05e7e81aeb366ad71eb407920da262fa23869dbb1796882899b2308be0'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def stage(archive, work):
    patch = ROOT / 'scripts/frp-v0.72.0-managed-stcp.patch'
    if digest(patch) != PATCH or digest(archive) != ZIP:
        raise ValueError('unreviewed managed STCP source inputs')
    with zipfile.ZipFile(archive) as z:
        z.extractall(work)
    vendor = work / (MODULE + '@' + VERSION)
    subprocess.run(['git', 'apply', '--unidiff-zero', '--whitespace=error', str(patch)], cwd=vendor, check=True)
    post = hashlib.sha256()
    for line in patch.read_text().splitlines():
        if line.startswith('+++ b/'):
            path = line[6:]
            post.update(path.encode() + b'\x00' + hashlib.sha256((vendor / path).read_bytes()).digest())
    if post.hexdigest() != "40e162e8e88a65b15a35daa6d07dc2ca9831acb412dc13a1342b427cdb6e63a3":
        raise ValueError('managed STCP source projection failed')
    # Build the helper against FRP's locked graph. Happy itself only sees
    # its own go.mod and does not import the modified upstream server.
    src = work / 'helper'
    for rel in ('internal/frpingress', 'cmd/happy-frp-managed-helper'):
        (src / rel).mkdir(parents=True)
        for path in (ROOT / rel).glob('*.go'):
            shutil.copyfile(path, src / rel / path.name)
    mod = (vendor / 'go.mod').read_text().replace(
        'module ' + MODULE + '\n', 'module happy.local/happy\n', 1)
    mod += f'\nrequire {MODULE} {VERSION}\nreplace {MODULE} => ../{MODULE}@{VERSION}\n'
    (src / 'go.mod').write_text(mod)
    shutil.copyfile(vendor / 'go.sum', src / 'go.sum')
    return src, vendor


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--frp-zip', type=Path, required=True)
    parser.add_argument('--arch', choices=('amd64', 'arm64'), required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check-inputs', action='store_true')
    mode.add_argument('--output', type=Path)
    args = parser.parse_args()
    env = dict(os.environ, GOENV='off', GOWORK='off', GOFLAGS='', GOTOOLCHAIN='local',
               GOOS='linux', GOARCH=args.arch, CGO_ENABLED='0', GOPROXY='off',
               GOTELEMETRY='off')
    if subprocess.check_output(['go', 'env', 'GOVERSION'], env=env).strip() != b'go1.27.4':
        parser.error('requires Go 1.27.4')
    dest = args.output.absolute() if args.output else None
    if dest and (dest.exists() or dest.is_symlink() or not dest.parent.is_dir()):
        parser.error('output must be a fresh directory under an existing directory')
    with tempfile.TemporaryDirectory(dir=dest.parent if dest else None) as tmp:
        src, vendor = stage(args.frp_zip, Path(tmp))
        helper = './cmd/happy-frp-managed-helper'
        tag = '-tags=happy_managed_stcp_helper'
        subprocess.run(['go', 'list', '-buildvcs=false', '-mod=readonly', '-deps', tag, helper],
                       env=env, cwd=src, stdout=subprocess.DEVNULL, check=True)
        if args.check_inputs:
            print('managed helper dependencies resolved; no binary built')
            return
        bundle = Path(tmp) / 'bundle'
        bundle.mkdir()
        for cwd, tags, target, name in (
                (src, tag, helper, 'happy-frp-managed-helper'),
                (ROOT, '-tags=happy_managed_stcp_owner', './cmd/happy', 'happy')):
            subprocess.run(['go', 'build', '-mod=readonly', '-trimpath', '-buildvcs=false',
                            tags, '-o', str(bundle / name), target], cwd=cwd, env=env, check=True)
            (bundle / name).chmod(0o755)
        shutil.copyfile(vendor / 'LICENSE', bundle / 'FRP-LICENSE')
        manifest = {'linux': args.arch, 'frp': VERSION, 'sourceSHA256': ZIP,
                    'patchSHA256': PATCH, 'files': {p.name: digest(p) for p in bundle.iterdir()}}
        (bundle / 'managed-stcp.json').write_text(json.dumps(manifest, sort_keys=True) + '\n')
        bundle.rename(dest)


if __name__ == '__main__':
    main()
