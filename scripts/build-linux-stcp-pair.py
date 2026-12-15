"""Explicit Linux-only build: ordinary portable/ABI1 pair plus a separate STCP v3 service kit.
Use a fresh private checkout with locked local dependencies. No installation, signing or start.
"""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import runpy
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[1]
native = runpy.run_path(str(ROOT/'scripts/native-packages.py'))
cohort = runpy.run_path(str(ROOT/'scripts/build-managed-stcp-cohort.py'))
need = cohort['need']
pair = cohort['pair']


def fresh():
    # package.sh owns its original paths and replaces the Linux checksums.
    # Require a fresh namespace even if an earlier version had different names.
    for path in (ROOT/'bin', ROOT/'bin/packages', ROOT/'bin/native-helper'):
        if os.path.lexists(path):
            st = path.lstat()
            need(stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and st.st_mode & 0o722 == 0o700
                 and (path == ROOT/'bin' or not os.listdir(path)), 'use a fresh Linux checkout')


def inputs(args):
    identity = native['source_identity'](ROOT)
    need(identity['sourceCommit'] == args.source_commit and identity['sourceTree'] ==
         cohort['source'](args.source_commit) == args.source_tree, 'source changed')
    web = ROOT/'web'
    lock = web/'package-lock.json'
    cohort['installed'](web, lock.read_bytes())
    node = (ROOT/'.node-version').read_text().strip()
    npm = cohort['sbom']['PINNED_NPM']
    need(subprocess.check_output(['node', '--version'], cwd=web).strip() == ('v'+node).encode()
         and subprocess.check_output(['npm', '--offline', '--version'], cwd=web).strip() == npm.encode()
         and (ROOT/'.go-version').read_text().strip() == '1.27.4'
         and subprocess.check_output(['go', 'env', 'GOVERSION'], cwd=ROOT).strip() == b'go1.27.4',
         'unexpected toolchain')
    return identity, dict(node=node, npm=npm, lockSHA256=cohort['digest'](lock))


def standard(version, identity, web):
    products = {}
    for arch in cohort['ARCHES']:
        actual = native['verified_program'](ROOT, version, arch, 'product', identity)
        need(native['product_web_pin'](ROOT, version, arch, actual) == web and
             actual['goVersion'] == 'go1.27.4', 'missing or different V2 frontend evidence')
        record = native['closed_json'](native['record_path'](ROOT, version, arch, 'product'))
        need(record['command'] == ['sh', 'scripts/go.sh', 'build', '-trimpath', '-buildvcs=true',
                                    '-ldflags', '-s -w', '-o', actual['path'], './cmd/happy'],
             'unexpected product build command')
        products[arch] = {key:actual[key] for key in ('sha256', 'verificationSHA256')}
    return products


def retained(version):
    packages = ROOT/'bin/packages'
    legacy, bundles = native['archive_names'](version, linux_only=True)
    archives = {name:native['archive_observation'](packages/name) for name in legacy + bundles}
    observed = {}
    paths = [packages/'SHA256SUMS.linux']
    for arch in cohort['ARCHES']:
        paths += [packages/f'happy-{version}-linux-{arch}/happy',
                  ROOT/f'bin/native-helper/happy-native-{version}-linux-{arch}']
        paths += [native['record_path'](ROOT, version, arch, role)
                  for role in ('inventory', 'helper', 'product')]
    for path in paths:
        st = path.lstat()
        need(path.resolve(strict=True) == path and stat.S_ISREG(st.st_mode) and st.st_nlink == 1
             and st.st_uid == os.geteuid() and not st.st_mode & 0o022, 'unsafe build input')
        observed[path] = (st.st_dev, st.st_ino, st.st_size, st.st_ctime_ns)
    return archives, observed


def compare(args, before, report, web):
    identity, frontend = before
    need(report['sourceTree'] == args.source_tree and report['frontend'] == frontend
         and report['webSHA256'] == web and inputs(args) == before and
         cohort['web_digest'](ROOT/'web/dist') == web == native['web_entry_snapshot'](ROOT),
         'different source, frontend or tools')


def produce(args, stage):
    before = inputs(args)
    version = args.version
    service = stage/'service'
    clients = args.frpc_archives
    pins = [cohort['supplement']['PINS'][a][0] for a in cohort['ARCHES']] if clients else None
    cohort['assemble'](args.frp_zip, args.source_commit, service, systemd_checker=True, clients=clients)
    receipt = cohort['digest'](service/'cohort.json')
    report = cohort['approved_service'](service, args.source_commit, receipt, clients, pins)
    web = report['webSHA256']
    compare(args, before, report, web)
    fresh()
    subprocess.run(['sh', 'scripts/package.sh', '--linux-only', version], cwd=ROOT, check=True)
    archives, observed = retained(version)
    products = standard(version, before[0], web)
    raw = subprocess.check_output(['python3', '-B', 'scripts/verify-packages.py', '--native-handoff',
                                   '--linux-only', version], cwd=ROOT)
    review = native['parse_closed_json'](raw)
    rows = []
    for arch in cohort['ARCHES']:
        name = f'happy-native-{version}-linux-{arch}.tar.gz'
        helper = ROOT/f'bin/native-helper/happy-native-{version}-linux-{arch}'
        rows.append(dict(arch=arch, bundle=name, bundleSHA256=archives[name][1],
                         helperSHA256=native['digest'](helper)))
    need(review == dict(format='happy-native-review-v1', approved=False, sourceCommit=args.source_commit,
                        sourceTree=args.source_tree, artifacts=rows) and review['approved'] is False,
         'unexpected Linux handoff')
    result = dict(format='happy-linux-stcp-pair-v1', approved=False, version=version, **before[0],
                  frontend=before[1], webDistSHA256=web, cohortSHA256=receipt, products=products,
                  archives={name:entry[1] for name,entry in archives.items()})
    note = stage/'pairing.json'
    data = native['json_bytes'](result)
    with note.open('xb') as out:
        out.write(data)
        os.fchmod(out.fileno(), 0o600)
    compare(args, before, report, web)
    need(standard(version, before[0], web) == products and retained(version) == (archives, observed),
         'Linux build changed')
    need(cohort['approved_service'](service, args.source_commit, receipt, clients, pins) == report,
         'service kit changed')
    need(cohort['source'](args.source_commit) == args.source_tree, 'source changed')
    info = note.lstat()
    need(set(os.listdir(stage)) == {'service', note.name} and info.st_nlink == 1 and
         stat.S_IMODE(info.st_mode) == 0o600 and native['read_build_metadata'](note) == data,
         'pair readback failed')


def main(argv):
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ('source-commit', 'source-tree', 'version'):
        p.add_argument('--'+key, required=True)
    p.add_argument('--frp-zip', type=Path, required=True)
    p.add_argument('--frpc-archives', nargs=2, type=Path, metavar=('AMD64', 'ARM64'))
    p.add_argument('--output', type=Path, required=True)
    keys = [arg.split('=',1)[0] for arg in argv if arg.startswith('--')]
    if len(keys) != len(set(keys)):
        p.error('provide each selection only once')
    args = p.parse_args(argv)
    native['package_request']([args.version])
    dest = args.output
    need(dest.is_absolute() and dest.parent.resolve(strict=True) == dest.parent
         and not dest.is_relative_to(ROOT) and not os.path.lexists(dest), 'fresh external path required')
    fresh()
    publish = pair['native_publisher'](require_exclusive=True)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    require = cohort['require_directory']
    with ExitStack() as stack:
        parent = os.open(dest.parent, flags)
        stack.callback(os.close, parent)
        require(None, dest.parent, parent, 0o700)
        name = '.happy-pair-' + secrets.token_hex(16)
        os.mkdir(name, mode=0o700, dir_fd=parent)
        stage = os.open(name, flags, dir_fd=parent)
        stack.callback(os.close, stage)
        try:
            require(parent, name, stage, 0o700)
            produce(args, dest.parent/name)
            need(dest.parent.resolve(strict=True) == dest.parent, 'output parent changed')
            require(None, dest.parent, parent, 0o700)
            require(parent, name, stage, 0o700)
            publish(name, dest.name, source_fd=parent, dest_fd=parent)
        except BaseException:
            # No fallback across filesystems; never clean standard output or the final name.
            if shutil.rmtree.avoids_symlink_attacks and sys.version_info >= (3, 11):
                require(parent, name, stage, 0o700)
                shutil.rmtree(name, dir_fd=parent)
            raise


if __name__ == '__main__':
    for key in list(os.environ):
        if key.startswith(('GIT_', 'PYTHON')) or key in ('GOROOT', 'GOEXPERIMENT', 'NODE_OPTIONS'):
            del os.environ[key]
    os.environ.update(GIT_NO_REPLACE_OBJECTS='1', GIT_NO_LAZY_FETCH='1', GIT_ALLOW_PROTOCOL='file',
                      GOENV='off', GOWORK='off', GOFLAGS='', GOTOOLCHAIN='local', GOPROXY='off',
                      GOPRIVATE='', GONOPROXY='', GONOSUMDB='', GOINSECURE='', GOVCS='*:off',
                      GOAUTH='off', GOSUMDB='sum.golang.org file:///dev/null', GOTELEMETRY='off',
                      npm_config_offline='true', PYTHONDONTWRITEBYTECODE='1')
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, tarfile.TarError,
            subprocess.CalledProcessError) as exc:
        raise SystemExit('Pair not confirmed. Preserve any existing Linux outputs. ' + str(exc))
    print('Linux and separate STCP service pair checked. No installation or activation.')
