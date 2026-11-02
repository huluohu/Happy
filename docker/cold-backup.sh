#!/bin/sh
# Explicit operator action; stops this Compose service and leaves it stopped.
set -eu
cd "$(dirname "$0")/.."
[ ! -L backup ] || { printf '%s\n' 'backup_directory_symlink_denied' >&2; exit 1; }
umask 077
mkdir -p backup
happy_backup_tmp=$(mktemp "$PWD/backup/happy-volume.XXXXXX")
happy_backup_complete=false
happy_backup_cleanup() { if [ "$happy_backup_complete" = false ]; then rm -f -- "$happy_backup_tmp"; fi; }
trap happy_backup_cleanup 0
trap 'exit 1' HUP INT TERM
docker compose stop happy
docker compose run --rm --no-deps -T --entrypoint /bin/tar happy -C /var/lib/happy -czf - . > "$happy_backup_tmp"
happy_backup_complete=true
printf 'Private cold archive: %s\nService remains stopped.\n' "$happy_backup_tmp"
