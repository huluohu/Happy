#!/bin/sh
# Run only for an existing, stopped regional HTTPS deployment from its own host.
set -eu
set -f
fail() { printf '%s\n' "$1" >&2; exit 1; }
mode=
if [ "$#" -gt 1 ]; then fail 'usage: enroll-regional-files.sh [--check]'; fi
if [ "$#" -eq 1 ]; then [ "$1" = --check ] || fail 'usage: enroll-regional-files.sh [--check]'; mode=$1; fi
cd "$(dirname "$0")/.."
# Legacy single-volume helpers do not select the Hub project automatically.
: "${COMPOSE_FILE:=$PWD/docker/compose/source.yml}"
export COMPOSE_FILE
container=$(docker compose --project-directory "$PWD" ps --all --quiet happy) || fail folders_instance_lookup_failed
case "$container" in ''|*[!a-f0-9]*) fail folders_needs_one_existing_instance;; esac
[ "${#container}" -eq 64 ] || fail folders_needs_one_existing_instance
inspect() { docker container inspect --format '{{.Id}}|{{.Image}}|{{.State.Running}}|{{.State.StartedAt}}' "$container"; }
captured=$(inspect) || fail folders_source_inspection_failed
case "$captured" in "$container|sha256:"*"|false|"*) ;; *) fail folders_stop_current_instance_first;; esac
HAPPY_BACKUP_EXPECT_CONTAINER=$container sh docker/cold-backup.sh --regional-https --check
rest=${captured#*|}
image=${rest%%|*}
hash=${image#sha256:}
case "$hash" in ''|*[!a-f0-9]*) fail folders_requires_pinned_image;; esac
[ "${#hash}" -eq 64 ] || fail folders_requires_pinned_image
[ "$(docker compose --project-directory "$PWD" ps --all --quiet happy)" = "$container" ] && [ "$(inspect)" = "$captured" ] || fail folders_source_changed
if [ "$mode" = --check ]; then
  printf '%s\n' 'Stopped regional project and mount layout verified; no changes.'
  exit 0
fi
[ -t 0 ] && [ -t 1 ] || fail folders_requires_local_terminal
printf '%s\n' 'This command will create an empty separate Happy file library on the captured volume.'
printf '%s\n' 'It will not merge or move existing files. Review the plan ID in the terminal.'
docker run --rm --interactive --tty --pull never --network none --read-only --user 10001:10001 \
  --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 32 --memory 256m --no-healthcheck \
  --volumes-from "$container" --entrypoint /usr/local/bin/happy "$image" \
  folders-enroll --data /var/lib/happy --owner-input /run/happy-cloud/folders-owner.json
[ "$(inspect)" = "$captured" ] || fail folders_source_changed_after_enrollment
HAPPY_BACKUP_EXPECT_CONTAINER=$container sh docker/cold-backup.sh --regional-https --check
printf '%s\n' 'Enrollment published; remove the temporary folders-owner.json and restart the same project separately.'
