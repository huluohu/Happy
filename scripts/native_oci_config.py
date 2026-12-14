"""Canonical config bytes for an engine-free Happy native-frp-product image.

The caller must verify all layer bodies, the order and role of both upper
diff IDs and the native revision/tree independently. This constructs neither
an image nor build evidence. Healthcheck is a Docker extension to OCI image
config: an OCI-only consumer may ignore it; require a separate runtime check.
"""
import json
import re

from native_oci_inputs import DIGEST, checked_inputs

GIT_ID = re.compile('[0-9a-f]{40}')
BASE_PATH = 'PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'


def image_config(recipe, arch, index_bytes, manifest_bytes, config_bytes, *,
                 assets_diff_id, happy_diff_id, revision, tree):
    """Project only reviewed Debian defaults. Upper IDs are uncompressed sha256: IDs."""
    base = checked_inputs(recipe, 'debian', arch, index_bytes, manifest_bytes, config_bytes)
    cfg = json.loads(config_bytes.decode('utf-8'))
    env = [BASE_PATH]
    if (cfg.get('config') != dict(Cmd=['bash'], Entrypoint=[], Env=env)
            or (arch == 'arm64' and cfg.get('variant') != 'v8')):
        raise ValueError('unexpected Debian runtime defaults or variant')
    for oid in (revision, tree):
        if type(oid) is not str or not GIT_ID.fullmatch(oid) or oid == '0' * 40:
            raise ValueError('invalid native source identity')
    diffs = [layer.diff_id for layer in base.layers] + [assets_diff_id, happy_diff_id]
    if (not all(type(d) is str and DIGEST.fullmatch(d) and d != 'sha256:' + '0' * 64 for d in diffs)
            or len(set(diffs)) != len(diffs)):
        raise ValueError('invalid or reused diff ID')

    labels = {
        'org.opencontainers.image.source': 'https://github.com/huluohu/Happy',
        'org.opencontainers.image.revision': revision,
        'org.opencontainers.image.base.digest': base.manifest,
        'io.happy.source.tree': tree,
    }
    binary = '/usr/local/bin/happy'
    runtime = dict(
        Env=env, Labels=labels, User='10001:10001', WorkingDir='/var/lib/happy',
        ExposedPorts={'16666/tcp': {}}, StopSignal='SIGTERM', Entrypoint=[binary],
        Cmd=['-data', '/var/lib/happy', '-listen', '127.0.0.1:16666', '-container-bind',
             '0.0.0.0:16666', '-password-policy', '/var/lib/happy/password-policy.json'],
        Healthcheck=dict(Test=['CMD', binary, '-healthcheck'], Interval=10_000_000_000,
                         Timeout=3_000_000_000, StartPeriod=5_000_000_000, Retries=3))
    result = dict(os='linux', architecture=arch, config=runtime,
                  rootfs=dict(type='layers', diff_ids=diffs))
    if arch == 'arm64':
        result['variant'] = 'v8'
    return json.dumps(result, sort_keys=True, separators=(',', ':')).encode('ascii')
