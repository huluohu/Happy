"""Owned Compose cold-restore witness; never operates on an existing deployment."""
import os
from pathlib import Path
import re
import secrets
import shutil
import sys


def verify_restored_owner(request, new_client, old_owner, owner, bootstrap, marker):
    import json
    assert request('/api/state', opener=old_owner)[0] == 401, 'source session unexpectedly valid on restored instance'
    fresh, denied = new_client(), new_client()
    status, payload = request('/api/auth/mode', opener=fresh)
    assert status == 200 and json.loads(payload)['kind'] == 'local-account', 'restored authentication mode differs'
    assert request('/api/login', owner, fresh)[0] == 200, 'restored owner could not sign in'
    status, payload = request('/api/state', opener=fresh)
    assert status == 200, 'restored owner state not readable'
    rows = [row for row in json.loads(payload)['services'] if row.get('name') == marker['name']]
    assert (len(rows) == 1 and rows[0].get('enabled') is False
            and all(rows[0].get(k) == marker[k] for k in ('listen', 'target'))), 'restored marker differs'
    assert request('/api/auth/mode', opener=denied)[0] == 200
    assert request('/api/login', {'token': bootstrap}, denied)[0] == 401, 'bootstrap regained authority on restored instance'


def capture_upgrade_backup(execute, root, scratch, compose_files, project):
    assert re.fullmatch(r'happy-docker-test-[a-f0-9]{12}', project), 'not an owned upgrade project'
    backup_root = scratch / 'cold-backup'
    copied = backup_root / 'docker'
    copied.mkdir(parents=True, mode=0o700)
    for filename in ('cold-backup.sh', 'verify-cold-backup.py'):
        shutil.copyfile(root / 'docker' / filename, copied / filename)
    output = execute(['sh', str(copied / 'cold-backup.sh')], extra_env={
        'COMPOSE_PROJECT_NAME': project,
        'COMPOSE_FILE': os.pathsep.join(map(str, compose_files)),
        'COMPOSE_PATH_SEPARATOR': os.pathsep,
    }).decode()
    proof = re.fullmatch(r'Private cold archive: ([^\n]+)\nSHA-256: ([a-f0-9]{64})\nCaptured instance remains stopped\.\n', output)
    assert proof, 'cold backup did not produce its final evidence'
    archive = Path(proof[1])
    assert (archive.parent == backup_root / 'backup' and re.fullmatch(r'happy-volume\.[A-Za-z0-9]{6}', archive.name)
            and archive.is_file() and not archive.is_symlink()), 'archive not owned by the test'
    return archive, proof[2]


def apply_operator_upgrade(execute, root, scratch, project, port, source, previous, candidate):
    """Call the operator entrypoint unmodified, in the harness's private project."""
    assert re.fullmatch(r'happy-docker-test-[a-f0-9]{12}', project)
    assert re.fullmatch(r'[a-f0-9]{64}', source)
    assert all(re.fullmatch(r'sha256:[a-f0-9]{64}', image) for image in (previous, candidate))
    assert previous != candidate and 1 <= port <= 65535
    run_root = scratch / 'operator-upgrade'
    copied = run_root / 'docker'
    copied.mkdir(parents=True, mode=0o700)
    (run_root / 'docker/compose').mkdir(parents=True, exist_ok=True)
    shutil.copyfile(root / 'docker/compose/source.yml', run_root / 'docker/compose/source.yml')
    for filename in ('upgrade-local.py', 'install-local.py', 'local-image-pin.py', 'verify-restore-mount.py', 'cold-backup.sh', 'verify-cold-backup.py'):
        shutil.copyfile(root / 'docker' / filename, copied / filename)
    cmd = [sys.executable, '-B', str(copied / 'upgrade-local.py'),
           '--project', project, '--port', str(port),
           '--source-container', source, '--image', candidate]
    plan = f'upgrade_plan_verified project={project} source={source} from={previous} to={candidate}\n'
    assert execute(cmd, timeout=60).decode() == plan and not (run_root / 'backup').exists()
    out = execute(cmd + ['--apply'], timeout=1100).decode()
    assert out.startswith(plan), 'operator plan changed at apply time'
    proof = re.fullmatch(
        r'upgrade_backup_verified archive=([^\n]+)\nSHA-256: ([a-f0-9]{64})\n'
        r'upgrade_created_receipt_saved file=docker-upgrade-created\.local-' + re.escape(project)
        + r'-([a-f0-9]{64})\.json container=\3\n'
        + r'upgrade_login_receipt_saved file=docker-upgrade\.local-' + re.escape(project)
        + r'-\3\.json\nupgrade_container_ready container=\3 image=' + re.escape(candidate)
        + r' account_login_not_checked\n', out[len(plan):])
    assert proof, 'operator did not verify replacement'
    archive = Path(proof[1])
    assert (archive.parent == run_root / 'backup' and re.fullmatch(r'happy-volume\.[A-Za-z0-9]{6}', archive.name)
            and archive.is_file() and not archive.is_symlink() and proof[3] != source)
    return archive, proof[2], proof[3]


def verify_cold_restore(execute, root, scratch, cold_archive, image, source_project, source_id,
                        restore_port, request, new_client, old_owner, owner, bootstrap, marker):
    assert re.fullmatch(r'happy-docker-test-[a-f0-9]{12}', source_project)
    assert re.fullmatch(r'[a-f0-9]{64}', source_id)
    assert re.fullmatch(r'sha256:[a-f0-9]{64}', image)
    stage = scratch / 'restore-stage'
    stage.mkdir(mode=0o700)
    archive, digest = cold_archive
    output = execute([sys.executable, '-B', str(root / 'docker/restore-cold-volume.py'), str(archive),
                      '--sha256', digest, '--private-parent', str(stage), '--image', image], timeout=480).decode()
    proof = re.fullmatch(r'restore_volume_bytes_verified (happy-restore-([a-f0-9]{32}))\n', output)
    assert proof, 'fresh restore volume bytes were not verified'
    volume, suffix = proof.groups()
    project = 'happy-docker-restore-' + secrets.token_hex(8)
    source_volume = source_project + '_happy_data'
    assert volume != source_volume and project != source_project
    scoped = {'HAPPY_RESTORE_VOLUME': volume, 'HAPPY_RESTORE_IMAGE': image, 'HAPPY_PORT': str(restore_port)}
    restore_root = scratch / 'restore-project'
    (restore_root / 'docker').mkdir(mode=0o700, parents=True)
    (restore_root / 'docker/compose/compat').mkdir(parents=True)
    for filename in ('docker/compose/source.yml', 'docker/compose/compat/restore.yml'):
        shutil.copyfile(root / filename, restore_root / filename)
    for filename in ('start-restored-local.py', 'install-local.py', 'local-image-pin.py',
                     'verify-restore-mount.py', 'restore-cold-volume.py', 'stage-cold-restore.py',
                     'verify-cold-backup.py'):
        shutil.copyfile(root / 'docker' / filename, restore_root / 'docker' / filename)
    compose = ['docker', 'compose', '--project-directory', str(restore_root), '-p', project, '-f', str(restore_root / 'docker/compose/source.yml'),
               '-f', str(restore_root / 'docker/compose/compat/restore.yml')]

    def dc(*args):
        return execute(compose + list(args), extra_env=scoped)

    def check_mount(cid, phase):
        checked = execute([sys.executable, '-B', str(root / 'docker/verify-restore-mount.py'),
                           '--source-container', source_id, '--source-volume', source_volume,
                           '--restore-container', cid, '--restore-volume', volume,
                           '--image', image, '--project', project, '--port', str(restore_port), '--phase', phase])
        assert checked == ('restore_mount_verified phase=' + phase + '\n').encode()

    cmd = [sys.executable, '-B', str(restore_root / 'docker/start-restored-local.py'),
           '--source-container', source_id, '--source-volume', source_volume,
           '--restore-volume', volume, '--image', image, '--project', project,
           '--port', str(restore_port), '--archive', str(archive), '--sha256', digest]
    plan = f'restore_start_plan_verified project={project} volume={volume} image={image}\n'
    assert execute(cmd, timeout=120).decode() == plan, 'operator restore preview was not verified'
    out = execute(cmd + ['--apply'], timeout=480).decode()
    witnessed = (plan + f'restore_start_receipt_saved file=docker-restore-start.local-{project}.json\n'
                 'restore_prestart_archive_bytes_verified\n')
    ready = re.fullmatch(re.escape(witnessed) + r'restore_container_ready container=([a-f0-9]{64}) volume='
                        + re.escape(volume) + r' account_login_not_checked\n', out)
    assert ready and ready[1] != source_id, 'operator did not verify restored container; preserve it for inspection'
    try:
        check_mount(ready[1], 'healthy')
        verify_restored_owner(request, new_client, old_owner, owner, bootstrap, marker)
    finally:
        # Only a tool-confirmed fresh volume from this synthetic run may be removed.
        # Unknown results are never accepted or mounted, and the source volume is never used in cleanup.
        dc('down', '--remove-orphans')
        identity = execute(['docker', 'volume', 'inspect', '--format',
                            '{{.Name}}|{{index .Labels "org.happy.restore-run"}}', volume]).decode().strip()
        assert identity == volume + '|' + suffix, 'restored fixture volume identity changed'
        execute(['docker', 'volume', 'rm', volume])
