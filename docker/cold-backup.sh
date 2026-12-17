#!/bin/sh
# Explicit operator action on one existing Compose instance; never initializes a volume.
set -eu
set -f
mode=
regional=false
google=false
usage() { printf '%s\n' 'usage: cold-backup.sh [--regional-https | --regional-google-upload] [--check | --resume-after-backup]' >&2; exit 2; }
for option do
  case "$option" in
    --regional-https) [ "$regional" = false ] || usage; regional=true;;
    --regional-google-upload) [ "$regional" = false ] || usage; regional=true; google=true;;
    --check|--resume-after-backup) [ -z "$mode" ] || usage; mode=$option;;
    *) usage;;
  esac
done
cd "$(dirname "$0")/.."
# Legacy single-volume helpers do not select the Hub project automatically.
: "${COMPOSE_FILE:=$PWD/docker/compose/source.yml}"
export COMPOSE_FILE
fail() { printf '%s\n' "$1" >&2; exit 1; }
command -v python3 >/dev/null && command -v sha256sum >/dev/null ||
  fail backup_requires_python3_and_sha256sum
[ -r docker/verify-cold-backup.py ] || fail backup_verifier_unavailable
if [ "$regional" = true ] && [ ! -r docker/archive-regional-data.py ]; then
  fail backup_regional_archiver_unavailable
fi
container=$(docker compose --project-directory "$PWD" ps --all --quiet happy) || fail backup_instance_lookup_failed
case "$container" in ''|*[!a-f0-9]*) fail backup_requires_one_existing_instance;; esac
[ "${#container}" -eq 64 ] || fail backup_requires_one_existing_instance
if [ "${HAPPY_BACKUP_EXPECT_CONTAINER+x}" = x ]; then
  [ "$container" = "$HAPPY_BACKUP_EXPECT_CONTAINER" ] || fail backup_expected_instance_changed
fi
# The default retains its original single-volume allow-list. The optional
# profile must also prove its single, externally located input is read-only.
format='{{.Id}}|{{.Image}}|{{.Config.User}}|{{index .Config.Labels "com.docker.compose.service"}}|{{index .Config.Labels "com.docker.compose.project"}}|{{range $i, $m := .Mounts}}{{if $i}};{{end}}{{if eq $m.Destination "/var/lib/happy"}}{{$m.Type}}:{{$m.Name}}{{else if and (eq $m.Destination "/tmp") (eq $m.Type "tmpfs") (not (index $m "Name")) (not (index $m "Source"))}}tmpfs:tmp{{else if and (eq $m.Destination "/run/happy-cloud") (eq $m.Type "bind") (not $m.RW) (not (index $m "Name"))}}regional-input:ro{{else if and (eq $m.Destination "/run/happy-google-journal") (eq $m.Type "bind") $m.RW (not (index $m "Name"))}}google-journal:rw{{else}}unexpected{{end}}{{end}}|{{.State.StartedAt}}|{{.State.Running}}'
# Docker does not promise a stable ordering of Mounts between inspections.
# Canonicalize only the emitted mount labels; other identity fields are exact.
canonical_inspect() {
  python3 -c 'import sys
parts=sys.argv[1].split("|")
if len(parts) not in (8,9): raise SystemExit(1)
parts[5]=";".join(sorted(parts[5].split(";")))
print("|".join(parts))' "$1"
}
inspect() {
  raw=$(docker container inspect --format "$format" "$container") || return
  canonical_inspect "$raw"
}
original=$(inspect) || fail backup_instance_inspection_failed
old_ifs=$IFS
IFS='|'
# Deliberate field splitting only; glob expansion is disabled above, never eval.
set -- $original
IFS=$old_ifs
[ "$#" -eq 8 ] || fail backup_instance_shape_invalid
[ "$1" = "$container" ] && [ "$3" = '10001:10001' ] && [ "$4" = happy ] || fail backup_instance_identity_invalid
image=$2
case "$image" in sha256:*) image_hash=${image#sha256:};; *) fail backup_image_invalid;; esac
case "$image_hash" in ''|*[!a-f0-9]*) fail backup_image_invalid;; esac
[ "${#image_hash}" -eq 64 ] || fail backup_image_invalid
case "$5" in ''|*[!a-z0-9_-]*) fail backup_project_invalid;; esac
# Validate the typed mount set; compare the canonical identity at every step.
mount=''
tmpfs=false
saw_regional=false
saw_google=false
IFS=';'
set -- "$@" $6
IFS=$old_ifs
# The original eight identity fields remain positional while mount tokens
# occupy the remaining positions; do not invoke Docker for malformed sets.
started=$7
running=$8
project=$5
shift 8
for item do
  case "$item" in
    volume:*) [ -z "$mount" ] || fail backup_requires_named_data_volume
      mount=$item;;
    tmpfs:tmp) [ "$tmpfs" = false ] || fail backup_requires_named_data_volume
      tmpfs=true;;
    regional-input:ro)
      [ "$regional" = true ] && [ "$saw_regional" = false ] || fail backup_requires_named_data_volume
      saw_regional=true;;
    google-journal:rw)
      [ "$google" = true ] && [ "$saw_google" = false ] || fail backup_requires_named_data_volume
      saw_google=true;;
    *) fail backup_requires_named_data_volume;;
  esac
done
[ -n "$mount" ] && [ "$saw_regional" = "$regional" ] && [ "$saw_google" = "$google" ] || fail backup_requires_named_data_volume
volume=${mount#volume:}
case "$volume" in ''|*[!a-zA-Z0-9_.-]*) fail backup_requires_named_data_volume;; esac
case "$started" in ''|0001-*|*[!0-9TZ:.-]*) fail backup_requires_started_instance;; esac
case "$running" in true|false) ;; *) fail backup_instance_state_invalid;; esac
identity=${original%|*}
[ "$(docker volume inspect --format '{{.Name}}' "$volume")" = "$volume" ] || fail backup_volume_inspection_failed
[ ! -L backup ] || fail backup_directory_symlink_denied
exclusive() {
  if [ "$google" = true ]; then
    python3 docker/verify-cold-backup.py --exclusive-regional-google-volume "$container" "$volume"
  elif [ "$regional" = true ]; then
    python3 docker/verify-cold-backup.py --exclusive-regional-volume "$container" "$volume"
  else
    python3 docker/verify-cold-backup.py --exclusive-volume "$container" "$volume"
  fi
}
source_mount=$(exclusive) || fail backup_volume_may_be_shared
if [ "$mode" = --check ]; then
  [ "$(inspect)" = "$original" ] || fail backup_source_changed_during_preflight
  printf 'Cold backup preflight passed: project=%s container=%s volume=%s running=%s\n' \
    "$project" "$container" "$volume" "$running"
  exit 0
fi
same_exclusive_mount() {
  current_mount=$(exclusive) && [ "$current_mount" = "$source_mount" ] ||
    fail backup_volume_exclusivity_changed
}
# This mode opts into restoring prior availability, never starting an instance
# that the operator had already stopped or whose health we cannot establish.
inspect_health() {
  raw=$(timeout 5s docker container inspect --format "$format|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}" "$container") || return
  canonical_inspect "$raw"
}
if [ "$mode" = --resume-after-backup ]; then
  command -v timeout >/dev/null || fail backup_resume_requires_timeout
  [ "$running" = true ] || fail backup_resume_requires_running_source
  [ "$(inspect_health)" = "$original|healthy" ] || fail backup_resume_requires_healthy_source
fi
# Stop the captured full ID, not a re-resolved Compose name or replacement.
docker container stop --time 10 "$container" >/dev/null || fail backup_stop_unconfirmed
[ "$(inspect)" = "$identity|false" ] || fail backup_stopped_identity_changed
same_exclusive_mount
umask 077
mkdir -p backup
happy_backup_tmp=$(mktemp "$PWD/backup/happy-volume.XXXXXX")
happy_backup_complete=false
happy_backup_cleanup() { if [ "$happy_backup_complete" = false ]; then rm -f -- "$happy_backup_tmp"; fi; }
trap happy_backup_cleanup 0
trap 'exit 1' HUP INT TERM
if [ "$regional" = true ]; then
  # Scope the Docker copy to an exact path on the captured, stopped ID.
  # Never use --volumes-from here, which would also import the credential bind.
  python3 docker/archive-regional-data.py "$container" > "$happy_backup_tmp" ||
    fail backup_regional_data_copy_failed
else
  # Existing container reference pins its existing volume; if that container is
  # removed, Docker must fail rather than resolving/creating a named volume.
  docker run --rm --pull never --network none --read-only --user 10001:10001 \
    --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 128 --memory 512m \
    --volumes-from "$container:ro" --entrypoint /bin/tar "$image" \
    --format=ustar -C /var/lib/happy -czf - . > "$happy_backup_tmp"
fi
# Detect replacement/restart during the copy, including a restart followed by stop.
[ "$(inspect)" = "$identity|false" ] || fail backup_source_changed_during_copy
same_exclusive_mount
# Do not hand an unusable archive to the operator as a successful backup.
# Hash via stdin so the directory name cannot affect checksum output escaping.
checksum_output=$(sha256sum < "$happy_backup_tmp") || fail backup_checksum_failed
checksum=${checksum_output%% *}
layout=$(python3 docker/verify-cold-backup.py "$happy_backup_tmp" --sha256 "$checksum" --sync-created-archive) ||
  fail backup_archive_validation_failed
case "$layout" in
  backup_layout_inspected*' state_entry=present '*) ;;
  *) fail backup_archive_missing_state;;
esac
# The validated archive and both directory entries have now been synced.
# Refuse a source restart while the checker was validating/syncing.
[ "$(inspect)" = "$identity|false" ] || fail backup_source_changed_during_validation
same_exclusive_mount
happy_backup_complete=true
printf 'Private cold archive: %s\nSHA-256: %s\n' "$happy_backup_tmp" "$checksum"
if [ "$mode" != --resume-after-backup ]; then
  printf '%s\n' 'Captured instance remains stopped.'
  exit 0
fi
# From here the archive is valid even if start or health confirmation fails.
# Never retry an uncertain start or stop a potentially changed service.
[ "$(inspect)" = "$identity|false" ] || fail backup_resume_source_changed
timeout 30s docker container start "$container" >/dev/null || fail backup_resume_start_unconfirmed
old_started=${identity##*|}
stable=${identity%|*}
epoch=
attempts=0
while [ "$attempts" -lt 45 ]; do
  sample=$(inspect_health) || fail backup_resume_inspection_failed
  case "$sample" in "$stable|"*) state=${sample#"$stable|"};; *) fail backup_resume_source_changed;; esac
  started=${state%%|*}
  case "$started" in ''|0001-*|*[!0-9TZ:.-]*) fail backup_resume_epoch_invalid;; esac
  [ "$started" != "$old_started" ] || fail backup_resume_epoch_unchanged
  [ -z "$epoch" ] || [ "$epoch" = "$started" ] || fail backup_resume_epoch_changed
  epoch=$started
  case "$state" in
    "$epoch|true|healthy")
      same_exclusive_mount
      [ "$(inspect_health)" = "$sample" ] || fail backup_resume_source_changed
      printf '%s\n' 'Captured instance resumed and is healthy.'
      exit 0;;
    "$epoch|true|starting") ;;
    *) fail backup_resume_not_healthy;;
  esac
  attempts=$((attempts + 1))
  sleep 1
done
fail backup_resume_health_timeout
