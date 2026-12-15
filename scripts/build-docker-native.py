#!/usr/bin/env python3
"""Export two local Docker archives using the Linux programs produced by package.sh."""
import argparse
from contextlib import ExitStack, nullcontext
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import tarfile
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
PLANNER = runpy.run_path(str(ROOT / 'scripts/plan-docker-release.py'))
NATIVE = runpy.run_path(str(ROOT / 'scripts/native-packages.py'))
COHORT = runpy.run_path(str(ROOT / 'scripts/verify-platform-cohort.py'))
require = PLANNER['require']


def reviewed_frp(directory):
    # Use the reviewed native pins, not a user-supplied checksum. Read both
    # before invoking Buildx, then send only immutable bytes, never a host path.
    frp = runpy.run_path(str(Path(__file__).with_name('frp-native-supplement.py')))
    require(directory.is_absolute() and directory.resolve(strict=True) == directory,
            'expected an absolute FRP directory without symlinks')
    archives = {}
    for arch in PLANNER['ARCHES']:
        path = directory / ('frp_' + frp['VERSION'] + '_linux_' + arch + '.tar.gz')
        st = path.lstat()
        require(stat.S_ISREG(st.st_mode) and not st.st_mode & 0o222,
                'expected a read-only regular FRP archive')
        raw = frp['read_archive'](path)
        after = path.lstat()
        require(os.path.samestat(st, after) and st.st_ctime_ns == after.st_ctime_ns
                and st.st_size == len(raw), 'FRP input changed')
        files = frp['checked_members'](arch, raw)
        archives[arch] = raw, frp_payload(files)
    return archives


def frp_payload(files):
    # Only bytes from the architecture-specific authenticated archive may
    # define what the installer must have copied into the Docker image.
    expected = {}

    def add(path, data, mode):
        expected[path] = (mode, len(data), hashlib.sha256(data).hexdigest())

    for role in ('frpc', 'frps'):
        path = 'usr/local/libexec/happy/' + role
        add(path, files[role], 0o755)
        add(path + '.sha256', (expected[path][2] + '\n').encode('ascii'), 0o644)
    add('usr/share/doc/happy/licenses/frp-Apache-2.0.txt', files['LICENSE'], 0o644)
    return expected


def verify_frp_payload(path, expected):
    # The cohort reader has checked layer digests and bounds. Read without
    # extracting. The maintained recipe installs these paths exactly once;
    # reject masking or replacement rather than emulating a union mount.
    parents = {str(p) for name in expected for p in Path(name).parents}
    masks = {str(Path(p).with_name('.wh.' + Path(p).name))
             for p in parents.union(expected) if p != '.'}
    masks.update(str(Path(p) / '.wh..wh..opq') for p in parents)
    seen = set()
    with tarfile.open(path, 'r:') as outer:
        manifest = COHORT['metadata'](outer, 'manifest.json')
        for layer in manifest[0]['Layers']:
            with outer.extractfile(layer) as data, tarfile.open(fileobj=data, mode='r|*') as archive:
                for i, member in enumerate(archive):
                    require(i < 200000, 'FRP layer member limit exceeded')
                    name = str(Path(member.name))
                    require(name not in masks and not name.startswith('/') and '..' not in Path(name).parts,
                            'FRP path masked or ambiguous')
                    if name in parents:
                        require(member.isdir() and member.mode & 1, 'FRP parent is not traversable')
                    if name not in expected:
                        continue
                    mode, size, digest = expected[name]
                    require(name not in seen and member.isreg() and not member.issparse()
                            and member.mode == mode and member.uid == member.gid == 0
                            and member.size == size, 'FRP payload member or permissions differ')
                    with archive.extractfile(member) as stream:
                        require(hashlib.file_digest(stream, 'sha256').hexdigest() == digest,
                                'FRP payload bytes differ')
                    seen.add(name)
    require(seen == set(expected), 'FRP payload incomplete')


def write_context(root, revision, arch, product, context, *, frp=None):
    prefix = 'docker/happy-native/' + arch + '/'
    subprocess.run([*PLANNER['ARCHIVE'], '--prefix=' + prefix, '--add-file=' + product['path'],
                    '--prefix=', revision], cwd=root, stdout=context, check=True)
    context.seek(0)
    extra = prefix + 'frp.tar.gz'
    if frp is not None:
        with tarfile.open(fileobj=context, mode='a:') as archive:
            entry = tarfile.TarInfo(extra)
            entry.size, entry.mode = len(frp), 0o400
            archive.addfile(entry, io.BytesIO(frp))
        context.seek(0)
    with tarfile.open(fileobj=context, mode='r:') as archive:
        # The source plan checked a different Git archive. Check the exact
        # stream going to Buildx, including any intervening attribute changes.
        native = prefix + 'happy'
        entries = PLANNER['tracked'](root, revision)
        require(not any(path.startswith('docker/happy-native/') for path in entries),
                'unexpected native payload in context')
        COHORT['binary'](archive, native, arch, product['sha256'])
        if frp is not None:
            with COHORT['select'](archive, extra, len(frp)) as member:
                require(member.read() == frp, 'FRP build context differs')
            # Include the authenticated extra in the normal context audit
            # so mode, name, uniqueness and every tracked blob remain checked.
            obj = hashlib.sha1(b'blob ' + str(len(frp)).encode() + b'\x00',
                               usedforsecurity=False)
            obj.update(frp)
            entries[extra] = (0o400, obj.hexdigest())
        PLANNER['inspect_entries'](archive, entries, native=native)
    context.seek(0)


def write_cohort_context(root, revision, products, context, *, source_epoch):
    """Feed one reviewed two-platform Buildx request, with no source-product fallback."""
    arches = ("amd64", "arm64")
    require(type(products) is dict and set(products) == set(arches)
            and type(source_epoch) is int and 0 <= source_epoch < (1 << 33),
            "Expected exact native product pair and source epoch")
    entries = PLANNER["tracked"](root, revision)
    require(not any(p == "docker/happy-native" or p.startswith("docker/happy-native/") for p in entries),
            "Unexpected native payload in tracked source")
    for arch in arches:
        row = products[arch]
        require(row.get("arch") == arch and row.get("os") == "linux" and row.get("sourceCommit") == revision
                and isinstance(row.get("sha256"), str) and re.fullmatch("[0-9a-f]{64}", row["sha256"])
                and row["sha256"] != "0"*64,
                "Unverified native product in build context")
    require(products["amd64"]["sha256"] != products["arm64"]["sha256"],
            "Expected distinct platform binaries")
    require(context.seek(0, os.SEEK_END) == 0, "Expected fresh native cohort context")
    subprocess.run([*PLANNER["ARCHIVE"], revision], cwd=root, stdout=context, check=True)
    context.seek(0)
    native = {}
    stamp = NATIVE["OpenWrtProducts"].stamp
    with tarfile.open(fileobj=context, mode="a:") as archive:
        for arch in arches:
            product = products[arch]
            path = Path(product["path"])
            before = stamp(path)
            require(0 < before[2] <= 64 << 20, "Unbounded native product")
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
                observed = os.fstat(stream.fileno())
                require((observed.st_dev, observed.st_ino, observed.st_size) == before[:3],
                        "Native product changed before context read")
                binary = stream.read(observed.st_size + 1)
            require(len(binary) == before[2] and stamp(path) == before
                    and hashlib.sha256(binary).hexdigest() == product["sha256"], "Native product changed")
            name = f"docker/happy-native/{arch}/happy"
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode, entry.mtime = len(binary), 0o400, source_epoch
            archive.addfile(entry, io.BytesIO(binary))
            blob = hashlib.sha1(b"blob " + str(len(binary)).encode() + b"\0", usedforsecurity=False)
            blob.update(binary)
            entries[name] = (entry.mode, blob.hexdigest())
            native[arch] = name
            del binary
    context.seek(0)
    with tarfile.open(fileobj=context, mode="r:") as archive:
        for arch, name in native.items():
            COHORT["binary"](archive, name, arch, products[arch]["sha256"])
        PLANNER["inspect_entries"](archive, entries)
    context.seek(0)


def build_argv(revision, source, arch, product, *, source_epoch, bundled=False):
    # Buildx otherwise inherits SOURCE_DATE_EPOCH from the invoking host.
    # Bind generated image metadata to the verified native source, without
    # requesting layer timestamp rewriting from the Docker exporter.
    require(type(source_epoch) is int and 0 <= source_epoch < (1 << 33), 'invalid native source epoch')
    stage = 'native-frp-product' if bundled else 'native-product'
    network = ['--network', 'none'] if bundled else []
    return ['docker', 'buildx', 'build', '--file', 'Dockerfile', '--platform', 'linux/' + arch,
            '--label', 'org.opencontainers.image.revision=' + revision,
            '--label', 'org.opencontainers.image.source=' + source,
            *network, '--build-arg', 'SOURCE_DATE_EPOCH=' + str(source_epoch),
            '--build-arg', 'HAPPY_PRODUCT_STAGE=' + stage,
            '--build-arg', 'HAPPY_NATIVE_SHA256=' + product['sha256'],
            '--output', 'type=docker,dest=-', '-']


def check_creation(config, epoch):
    # BuildKit clamps, not necessarily replaces, the image time. Never
    # compare inherited base history with this checkout's epoch. If the
    # top-level time was omitted, require the final new history timestamp.
    created = config.get('created')
    if created is None:
        history = config.get('history')
        if isinstance(history, list) and history and isinstance(history[-1], dict):
            created = history[-1].get('created')
    invalid = 'invalid Docker image creation time'
    require(isinstance(created, str), invalid)
    parts = re.fullmatch(r'([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})'
                         r'(?:\.([0-9]{1,9}))?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])', created)
    require(parts is not None, invalid)
    try:
        instant = datetime.fromisoformat(parts[1] + parts[3])
    except ValueError:
        raise ValueError(invalid) from None
    # fromisoformat truncates sub-microsecond digits. Compare the whole
    # second separately so epoch + 1 ns cannot pass as an exact match.
    limit = datetime.fromtimestamp(epoch, timezone.utc)
    require(instant < limit or (instant == limit and not int(parts[2] or '0')),
            'Docker image creation time exceeds the approved source epoch')


def verify_pair_member(row, source, epoch):
    # Each archive has passed the cohort's image/layer and revision checks.
    # Recheck the finished pair, including the repository requested by the
    # operator: a Git commit can exist in more than one repository.
    path = Path(row['path'])
    require(COHORT['sha'](path) == row['sha256'], 'Docker archive changed during pair export')
    with tarfile.open(path) as archive:
        manifest = COHORT['metadata'](archive, 'manifest.json')
        config = COHORT['metadata'](archive, manifest[0]['Config'])
        check_creation(config, epoch)
        require(config['config']['Labels'].get('org.opencontainers.image.source') == source,
                'Docker repository label differs from the requested source')


OCI = 'application/vnd.oci.image.'


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def verify_layout(layout, index_bytes, inventory, bindings, products):
    # Inventory and index are the expected bytes/sizes from the pinned pair,
    # not reconstructed from potentially incomplete files in the new layout.
    require((layout / 'oci-layout').read_bytes() == encoded({'imageLayoutVersion': '1.0.0'})
            and (layout / 'index.json').read_bytes() == index_bytes, 'OCI layout metadata changed')
    blobs = layout / 'blobs/sha256'
    require({p.name for p in blobs.iterdir()} == set(inventory), 'OCI blob set differs')
    seen = set()

    def checked(desc):
        digest = desc['digest'].removeprefix('sha256:')
        size = desc['size']
        require(desc['digest'] == 'sha256:' + digest and inventory.get(digest) == size,
                'OCI descriptor differs from distribution input')
        path = blobs / digest
        if digest not in seen:
            require(path.stat().st_size == size and COHORT['sha'](path) == digest, 'OCI blob differs')
            seen.add(digest)
        return path

    descriptors = COHORT['obj'](index_bytes)['manifests']
    require(tuple(d['platform']['architecture'] for d in descriptors) == PLANNER['ARCHES'],
            'OCI platform roster differs')
    for desc in descriptors:
        arch = desc['platform']['architecture']
        manifest = COHORT['obj'](checked(desc).read_bytes())
        require((manifest['config'], manifest['layers']) == bindings[arch],
                'OCI config or ordered layers differ from Docker archive')
        config = COHORT['obj'](checked(manifest['config']).read_bytes())
        require(desc['platform'] == dict(architecture=config['architecture'], os=config['os'])
                and len(manifest['layers']) == len(config['rootfs']['diff_ids']), 'OCI platform or layers differ')
        for layer in manifest['layers']:
            top = checked(layer)
        # Read the selected image's actual executable, not just its platform label.
        with top.open('rb') as raw, tarfile.open(fileobj=raw) as tar:
            COHORT['binary'](tar, 'usr/local/bin/happy', arch, products[arch]['sha256'],
                             docker_executable=True)
    require(seen == set(inventory), 'unreferenced OCI blob')


def write_layout(output, rows, source, products, repository):
    layout = output / 'oci'
    blobs = layout / 'blobs/sha256'
    blobs.mkdir(parents=True)
    index, inventory, bindings, receipt = layout_material(rows, source, products, repository, output=output)
    (layout / 'oci-layout').write_bytes(encoded({'imageLayoutVersion': '1.0.0'}))
    (layout / 'index.json').write_bytes(index)
    (output / 'oci-receipt.json').write_bytes(receipt)
    return index, inventory, bindings, receipt


def layout_material(rows, source, products, repository, *, output=None, open_archive=None):
    # Without an output, derive the exact expected OCI bytes and descriptors
    # from approved Docker archives without creating even temporary files.
    inventory = {}

    def blob(stream, kind):
        digest = hashlib.sha256()
        size = 0
        with (tempfile.NamedTemporaryFile(dir=output) if output is not None else nullcontext()) as temp:
            while chunk := stream.read(1 << 20):
                if kind == 'layer.v1.tar' and not size and chunk.startswith(b'\x1f\x8b'):
                    kind += '+gzip'
                size += len(chunk)
                digest.update(chunk)
                if temp is not None:
                    temp.write(chunk)
            name = digest.hexdigest()
            if name not in inventory:
                if temp is not None:
                    temp.flush()
                    os.link(temp.name, output / 'oci/blobs/sha256' / name)
                inventory[name] = size
            require(inventory[name] == size, 'inconsistent duplicate OCI blob')
        return dict(mediaType=OCI + kind, size=size, digest='sha256:' + name)

    manifests = []
    bindings = {}
    require(tuple(row['architecture'] for row in rows) == PLANNER['ARCHES'], 'incomplete native pair')
    for row in rows:
        arch = row['architecture']
        # Preserve config bytes (including image ID, health check and diff IDs)
        # and each exact layer wire representation in Docker manifest order.
        with (open_archive(row) if open_archive else Path(row['path']).open('rb')) as stream:
            require(hashlib.file_digest(stream, 'sha256').hexdigest() == row['sha256'], 'Docker input changed')
            stream.seek(0)
            with tarfile.open(fileobj=stream, mode='r:*') as archive:
                image, = COHORT['metadata'](archive, 'manifest.json')
                with COHORT['select'](archive, image['Config'], 1 << 20) as config:
                    config_desc = blob(config, 'config.v1+json')
                layers = []
                for name in image['Layers']:
                    with COHORT['select'](archive, name, 384 << 20) as layer:
                        layers.append(blob(layer, 'layer.v1.tar'))
            stream.seek(0)
            require(hashlib.file_digest(stream, 'sha256').hexdigest() == row['sha256'], 'Docker input changed')
        # Snapshot the descriptor sequence from the verified Docker-save input
        # before assembling either the platform manifest or the index.
        bindings[arch] = (config_desc.copy(), [item.copy() for item in layers])
        manifest = dict(schemaVersion=2, mediaType=OCI + 'manifest.v1+json', config=config_desc, layers=layers)
        desc = blob(io.BytesIO(encoded(manifest)), 'manifest.v1+json')
        manifests.append(dict(desc, platform=dict(os='linux', architecture=arch)))
    index = encoded(dict(schemaVersion=2, mediaType=OCI + 'index.v1+json', manifests=manifests))
    result = dict(source=source['sourceCommit'], tree=source['sourceTree'], repository=repository,
                  binaries={a: p['sha256'] for a, p in products.items()},
                  archives={r['architecture']: r['sha256'] for r in rows},
                  indexDigest='sha256:' + hashlib.sha256(index).hexdigest(), indexSize=len(index),
                  manifests=manifests)
    return index, inventory, bindings, encoded(result) + b'\n'


def exclusive_publisher():
    # Both Linux distribution paths. An existence check followed by rename(2)
    # can replace even a concurrent writer's empty destination.
    require(sys.platform == 'linux', 'Docker archive export requires Linux renameat2(RENAME_NOREPLACE)')
    try:
        import ctypes
        rename = ctypes.CDLL(None, use_errno=True).renameat2
    except (ImportError, AttributeError, OSError):
        raise ValueError('Docker archive export requires libc renameat2; no unsafe fallback') from None
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int

    def publish(stage, output):
        at_fdcwd, no_replace = -100, 1
        if rename(at_fdcwd, os.fsencode(stage), at_fdcwd, os.fsencode(output), no_replace) != 0:
            error = ctypes.get_errno()
            raise OSError(error, 'Docker archive renameat2(RENAME_NOREPLACE) failed: ' + os.strerror(error))

    return publish


def portable_program(raw, prefix):
    # Only a pinned portable package's exact program becomes an input.
    # Never extract archive paths, links or permissions onto the build host.
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    data = decoder.decompress(raw, (128 << 20) + 1)
    require(decoder.eof and not decoder.unused_data and len(data) <= 128 << 20,
            'Expected one bounded portable gzip stream')
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as tar:
        seen = set()
        target = prefix + '/happy'
        for item in tar:
            name = item.name
            require(len(seen) < 10000 and name not in seen and str(Path(name)) == name
                    and '..' not in Path(name).parts and (name.startswith(prefix + '/')
                    or (name == prefix and item.isdir()))
                    and (item.isdir() or item.isreg()) and not item.issparse(),
                    'Unexpected portable member')
            seen.add(name)
        require(len(data) % 512 == 0 and len(data) >= tar.offset + 1024 and not any(memoryview(data)[tar.offset:]),
                'Expected one complete portable tar archive')
        require(target in seen and tar.getmember(target).mode & stat.S_IXUSR,
                'Missing executable in portable archive')
        with COHORT['select'](tar, target, 64 << 20) as member:
            return member.read()


def portable_transfer(scope, version, source, pins, approved, *, detached_inputs=None):
    NATIVE['package_request']([version])
    archives, records = approved.split(','), pins.split(',')
    hashes = archives + records
    require(len(archives) == len(records) == 2 and len(set(hashes)) == 4
            and all(re.fullmatch('[a-f0-9]{64}', pin) and pin != '0'*64 for pin in hashes),
            'Expected distinct portable and product record pins in amd64,arm64 order')
    if detached_inputs is None:
        packages = ROOT / 'bin/packages'
        records_dir, scratch = None, packages
        require(packages.resolve(strict=True) == packages, 'Expected canonical package inputs')
    else:
        packages, records_dir, scratch = detached_inputs
        dirs = (packages, records_dir, scratch)
        require(all(not left.is_relative_to(right) for i, left in enumerate(dirs)
                    for j, right in enumerate(dirs) if i != j), 'Detached input paths overlap')
        for directory in dirs:
            st = directory.lstat()
            require(directory.resolve(strict=True) == directory and stat.S_ISDIR(st.st_mode)
                    and st.st_uid == os.geteuid() and not st.st_mode & 0o022,
                    'Expected separately controlled detached Docker transfer directories')
    work = Path(scope.enter_context(tempfile.TemporaryDirectory(dir=scratch, prefix='.happy-input-')))
    originals, loose = {}, []
    stamp = NATIVE['OpenWrtProducts'].stamp

    def read(path, pin, limit):
        before = stamp(path)
        require(0 < before[2] <= limit, 'Unexpected transferred input size')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            info = os.fstat(fd)
            require((info.st_dev, info.st_ino, info.st_size) == before[:3], 'Input changed before read')
            data = stream.read(info.st_size + 1)
        require(len(data) == info.st_size and hashlib.sha256(data).hexdigest() == pin and stamp(path) == before,
                'Portable input changed or unapproved')
        originals[path] = before
        return data

    def unchanged():
        require(all(stamp(path) == before for path, before in originals.items())
                and all(not os.path.lexists(path) for path in loose), 'Portable inputs changed')

    for arch, digest, receipt in zip(PLANNER['ARCHES'], archives, records):
        prefix = f'happy-{version}-linux-{arch}'
        program = packages / prefix / 'happy'
        loose.append(program)
        unchanged()
        record = (NATIVE['record_path'](ROOT, version, arch, 'product') if records_dir is None
                  else records_dir / (arch + '-product.json'))
        raw = read(record, receipt, (16 if records_dir is None else 1) << 20)
        binary = portable_program(read(packages / (prefix + '.tar.gz'), digest, 96 << 20), prefix)
        for dest, content in ((NATIVE['record_path'](work, version, arch, 'product'), raw),
                              (work / 'bin/packages' / prefix / 'happy', binary)):
            dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with dest.open('xb') as out:
                os.fchmod(out.fileno(), 0o600)
                out.write(content)
        del binary, content
    unchanged()
    return NATIVE['OpenWrtProducts'](work, version, source, pins), unchanged


def build(version, revision, repository, *, oci_layout=False, frp_archives=None, transferred_products=None,
          preflight_only=False, portable_archives=None):
    with ExitStack() as scope:
        return build_pair(scope, version, revision, repository, oci_layout, frp_archives,
                          transferred_products, preflight_only, portable_archives)


def build_pair(scope, version, revision, repository, oci_layout, frp_archives,
               transferred_products, preflight_only, portable_archives):
    require(portable_archives is None or transferred_products is not None,
            'Portable archives require original transfer record pins')
    if preflight_only:
        require(transferred_products is not None and not oci_layout, 'Expected transfer pins without OCI export')
    source = NATIVE['source_identity'](ROOT)
    require(source['sourceCommit'] == revision, 'checkout must match the requested revision')
    plan = PLANNER['plan'](ROOT, revision, repository)
    require(type(source['sourceDateEpoch']) is int and source['sourceDateEpoch'] == plan['source_date_epoch'],
            'native source epoch differs from the selected Docker commit')
    # Native Git metadata may reflect a local replacement commit with the
    # same revision and time. Compare the tree used by Git archive itself.
    tree = PLANNER['git'](ROOT, 'rev-parse', '--verify', revision + '^{tree}').strip().decode('ascii')
    require(source['sourceTree'] == tree, 'native source tree differs from the selected Docker commit')
    # Validate BOTH build records, ELF machines, Go targets and VCS stamps before invoking Buildx.
    def check_local_web():
        # Match native package intake. Two historical v1 records lack any
        # frontend evidence; never combine one with a v2 web digest.
        require(len({NATIVE['product_web_pin'](ROOT, version, arch, product)
                     for arch, product in products.items()}) == 1, 'Native product web input evidence differs')

    transfer = None
    original_inputs = None
    if transferred_products is None:
        products = {arch: NATIVE['verified_program'](ROOT, version, arch, 'product', source)
                    for arch in PLANNER['ARCHES']}
        check_local_web()
    else:
        require(sys.platform == 'linux', 'Transferred products require private Linux staging')
        # Use the same closed record and local ELF checks as the native
        # OpenWrt handoff. Never access the recorded producer paths.
        if portable_archives is None:
            transfer = NATIVE['OpenWrtProducts'](ROOT, version, source, transferred_products)
        else:
            transfer, original_inputs = portable_transfer(scope, version, source, transferred_products,
                                                         portable_archives)
        products = {arch: transfer.product(arch, offline_metadata=True) for arch in PLANNER['ARCHES']}
        require(None not in transfer.web_pins, 'Expected both transferred web input digests')
    def check_transfer():
        transfer.check()
        if original_inputs is not None:
            original_inputs()

    archives = reviewed_frp(frp_archives) if frp_archives is not None else None
    if original_inputs is not None:
        check_transfer()
    if preflight_only:
        # Check custody again after the potentially slow FRP read. This is
        # not a transferable release receipt; the build repeats every check.
        require(NATIVE['source_identity'](ROOT) == source and PLANNER['plan'](ROOT, revision, repository) == plan,
                'Docker source changed during input verification')
        check_transfer()
        return dict(status='transferred-inputs-only', source=revision, tree=tree,
                    webDistSHA256=next(iter(transfer.web_pins)), frpChecked=archives is not None,
                    binaries={arch: product['sha256'] for arch, product in products.items()})
    output = ROOT / 'bin/packages' / ('happy-docker-' + version)
    if oci_layout or sys.platform == 'linux':
        require(not output.exists() and not output.is_symlink(), 'output already exists')
        publish = exclusive_publisher()
        # The default Linux pair also stays private until both builds and
        # the receipt are complete. A failed second build can be retried.
        prefix = '.happy-oci-' if oci_layout else '.happy-pair-'
        with tempfile.TemporaryDirectory(dir=output.parent, prefix=prefix) as private:
            stage = Path(private) / 'pair'
            result = export_pair(stage, revision, source, products, plan, publish=output,
                                 archives=archives, oci_layout=oci_layout)
            if transfer is not None:
                check_transfer()
            else:
                check_local_web()
            publish(stage, output)
            return result
    return export_pair(output, revision, source, products, plan, archives=archives, before_receipt=check_local_web)


def export_pair(output, revision, source, products, plan, *, publish=None, archives=None, oci_layout=False, before_receipt=None):
    # Publish only Docker-save pairs that the local pre-load review accepts.
    # Never strip names from an export or retag a host image.
    require_untagged = runpy.run_path(str(Path(__file__).with_name('pin-docker-native.py')))['require_untagged']
    # Preserve the receiver's private trio across a mode-preserving copy,
    # regardless of the producer's group-sharing defaults. Keep O_EXCL.
    def private_member(path, flags):
        return os.open(path, flags, 0o600)

    def check_private(paths):
        # Match received_docker's private file contract, including when the
        # archived bytes still hash correctly. Never repair permissions here.
        for path in paths:
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                    and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600,
                    'private Docker handoff required')

    output.mkdir(mode=0o700)
    rows = []
    for arch, product in products.items():
        path = output / ('happy-linux-' + arch + '.tar')
        # The ELF and immutable source archive can be much larger than a
        # system tmpfs. Keep the anonymous context on the private output volume.
        with tempfile.TemporaryFile(dir=output) as context:
            write_context(ROOT, revision, arch, product, context,
                          frp=archives[arch][0] if archives is not None else None)
            with open(path, 'xb', opener=private_member) as dest:
                subprocess.run(build_argv(revision, plan['source'], arch, product,
                                          source_epoch=source['sourceDateEpoch'], bundled=archives is not None),
                               cwd=ROOT, stdin=context, stdout=dest, check=True)
        row = dict(platform='docker', architecture=arch, path=str(path), sha256=COHORT['sha'](path))
        COHORT['artifact'](row, revision, source['sourceTree'], product['sha256'], None)
        require_untagged(path)
        if archives is not None:
            verify_frp_payload(path, archives[arch][1])
        rows.append(row)
    require(NATIVE['source_identity'](ROOT) == source, 'source changed during distribution build')
    for row in rows:
        verify_pair_member(row, plan['source'], source['sourceDateEpoch'])
    if oci_layout:
        index, inventory, bindings, oci_receipt = write_layout(output, rows, source, products, plan['source'])
        require(NATIVE['source_identity'](ROOT) == source, 'source changed during OCI export')
        for row in rows:
            verify_pair_member(row, plan['source'], source['sourceDateEpoch'])
    if publish is not None:
        members = [Path(row['path']) for row in rows]
        check_private(members)
        for row in rows:
            row['path'] = str(publish / Path(row['path']).name)
    if before_receipt is not None:
        before_receipt()
    result = dict(source=revision, tree=source['sourceTree'], artifacts=rows,
                  binaries={arch: p['sha256'] for arch, p in products.items()})
    with open(output / 'docker-pair.json', 'x', opener=private_member) as receipt:
        json.dump(result, receipt, sort_keys=True)
    if publish is not None:
        # Last readback in the private stage, before the no-replace rename.
        receipts = {'docker-pair.json': json.dumps(result, sort_keys=True).encode()}
        if oci_layout:
            verify_layout(output / 'oci', index, inventory, bindings, products)
            receipts['oci-receipt.json'] = oci_receipt
        for name, expected in receipts.items():
            path = output / name
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size == len(expected)
                    and path.read_bytes() == expected, 'OCI handoff receipt changed' if oci_layout else 'Docker handoff receipt changed')
        check_private([*members, output / 'docker-pair.json'])
    return result


class Once(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error('supply ' + option_string + ' only once')
        setattr(namespace, self.dest, value)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument('--version', required=True, action=Once)
    p.add_argument('--revision', required=True, action=Once)
    p.add_argument('--repository', required=True, action=Once)
    p.add_argument('--preflight-only', action='store_true',
                   help='check transferred native inputs and optional FRP only; no Buildx, image or release receipt')
    p.add_argument('--oci-layout', action='store_true',
                   help='also stage one local multi-platform OCI image layout without pushing or loading')
    p.add_argument('--frp-archives', type=Path, action=Once, metavar='DIR',
                   help='absolute directory of read-only official frp_0.72.0_linux_{amd64,arm64}.tar.gz; '
                        'disable network for RUN steps only, not pinned base image resolution')
    p.add_argument('--transferred-products', action=Once, metavar='AMD64_SHA256,ARM64_SHA256',
                   help='Linux: independent pins of the two original product JSON records copied with the programs')
    p.add_argument('--portable-archives', action=Once, metavar='AMD64_SHA256,ARM64_SHA256',
                   help='use pinned Linux portable tar.gz files instead of loose programs; still requires both product pins')
    args = p.parse_args()
    if args.portable_archives is not None and args.transferred_products is None:
        p.error('--portable-archives requires --transferred-products')
    if sys.argv[1:].count('--preflight-only') > 1:
        p.error('supply --preflight-only only once')
    if args.preflight_only and (args.transferred_products is None or args.oci_layout):
        p.error('--preflight-only requires --transferred-products and excludes --oci-layout')
    try:
        pair = build(args.version, args.revision, args.repository, oci_layout=args.oci_layout,
                     frp_archives=args.frp_archives,
                     transferred_products=args.transferred_products, preflight_only=args.preflight_only,
                     portable_archives=args.portable_archives)
        print(json.dumps(pair, sort_keys=True))
    except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, EOFError, subprocess.SubprocessError, tarfile.TarError, zlib.error) as e:
        if args.preflight_only:
            p.exit(1, 'Native Docker input preflight failed; no image built.\n')
        p.exit(1, f'Native Docker export failed: {e}\n')
