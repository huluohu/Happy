"""Evidence checks for the exact default, disposable Compose installation."""
import re


def default_compose_argv(root, project):
    assert re.fullmatch(r'happy-docker-test-[a-f0-9]{12}', project), 'not an owned fixture project'
    return ['docker', 'compose', '--project-directory', str(root), '-p', project, '-f', str(root / 'docker/compose/source.yml')]


def check_default_config(config, project, port):
    services = config['services']
    assert set(services) == {'happy'}, 'default Compose added a service'
    service = services['happy']
    assert service['build']['dockerfile'] == 'Dockerfile' and not service.get('image'), 'not the default Happy build'
    mounts = service['volumes']
    assert len(mounts) == 1, 'default Compose added persistent or host mounts'
    mount = mounts[0]
    assert (mount['type'], mount['source'], mount['target']) == ('volume', 'happy_data', '/var/lib/happy')
    assert not mount.get('read_only'), 'private default data volume is not writable'
    assert set(config['volumes']) == {'happy_data'}
    volume = config['volumes']['happy_data']
    assert volume['name'] == project + '_happy_data' and not volume.get('external'), 'nonfresh default volume'
    entries = service['ports']
    assert len(entries) == 1
    found = entries[0]
    assert (found['host_ip'], int(found['published']), found['target'], found['protocol']) == ('127.0.0.1', port, port, 'tcp')


def check_default_runtime(item, project, port):
    labels = item['Config']['Labels']
    assert labels.get('com.docker.compose.project') == project and labels.get('com.docker.compose.service') == 'happy'
    # Docker versions may list tmpfs here in addition to HostConfig.Tmpfs.
    mounts = item['Mounts']
    if any(m['Type'] == 'tmpfs' for m in mounts):
        tmp_mounts = [m for m in mounts if m['Type'] == 'tmpfs']
        assert len(tmp_mounts) == 1 and tmp_mounts[0]['Destination'] == '/tmp'
        mounts = [m for m in mounts if m['Type'] != 'tmpfs']
    assert len(mounts) == 1, 'actual default service has an extra mount'
    data = mounts[0]
    assert (data['Type'], data['Name'], data['Destination'], data['RW']) == (
        'volume', project + '_happy_data', '/var/lib/happy', True)
    tmpfs = item['HostConfig']['Tmpfs']
    assert set(tmpfs) == {'/tmp'} and {'nosuid', 'nodev', 'noexec'} <= set(tmpfs['/tmp'].split(','))
    published = {key: value for key, value in item['NetworkSettings']['Ports'].items() if value}
    assert published == {f'{port}/tcp': [{'HostIp': '127.0.0.1', 'HostPort': str(port)}]}, 'unexpected actual default publication'
