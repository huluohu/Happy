#!/bin/sh
# Official scanner, public database, local image archive; no socket or upload.
set -eu
# Bound Docker RPCs too: scanner's own timeout cannot stop a stalled export.
run_bounded() {
  python3 - "$@" <<'PYRUN'
import os,signal,subprocess,sys
command=subprocess.Popen(sys.argv[2:],start_new_session=True)
def stop():
    try: os.killpg(command.pid,signal.SIGTERM)
    except ProcessLookupError: pass
    try: command.wait(timeout=5)
    except subprocess.TimeoutExpired: pass
    # Include plugins that outlive their docker CLI parent.
    try: os.killpg(command.pid,signal.SIGKILL)
    except ProcessLookupError: pass
    command.wait()
def interrupted(signum,frame):
    raise KeyboardInterrupt
signal.signal(signal.SIGTERM,interrupted)
try:
    status=command.wait(timeout=int(sys.argv[1]))
except subprocess.TimeoutExpired:
    stop()
    print('Owned scanner Docker command timed out; inspect its exact named resources before retry.',file=sys.stderr)
    sys.exit(124)
except KeyboardInterrupt:
    stop()
    sys.exit(130)
sys.exit(status if status>=0 else 128-status)
PYRUN
}
image=${1:?usage: scan-docker-os.sh happy-local-image output.json}
report=${2:?output JSON required}
case "$image" in happy-*) ;; *) printf '%s\n' 'Use an explicitly owned happy-* candidate image.' >&2; exit 2;; esac
case "$image" in *[!A-Za-z0-9._/@:-]*) printf '%s\n' 'Invalid candidate image reference.' >&2; exit 2;; esac
scanner='aquasec/trivy:0.74.0@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969'
scan_uid=$(id -u)
scan_gid=$(id -g)
if [ "$scan_uid" -eq 0 ]; then printf '%s\n' 'Run this helper as an ordinary user.' >&2; exit 2; fi
scan_dir=$(mktemp -d "${TMPDIR:-/tmp}/happy-os-scan.XXXXXX")
scan_name="happy-os-scan-$(basename "$scan_dir" | tr '[:upper:]' '[:lower:]')"
scan_image="$scan_name:local"
db_name="$scan_name-db"
db_attempted=0
scan_attempted=0
image_attempted=0
cleanup_owned() {
  # A CLI timeout is not proof that the daemon removed its container/image.
  # Check ownership before removing a name, including a possible collision.
  if cleanup_owner=$(run_bounded 10 docker "$1" inspect --format '{{index .Config.Labels "happy.scan.owner"}}' "$2" 2>&1); then
    if [ "$cleanup_owner" != "$scan_name" ]; then
      printf '%s\n' "Name ownership differs; not removed: $1 $2" >&2
      return 1
    fi
    if [ "$1" = container ]; then
      run_bounded 20 docker container rm -f "$2" >/dev/null && return 0
    else
      run_bounded 20 docker image rm "$2" >/dev/null && return 0
    fi
  else
    case "$cleanup_owner" in *'No such object'*|*'No such container'*|*'No such image'*) return 0;; esac
  fi
  printf '%s\n' "Cleanup not confirmed: $1 $2" >&2
  return 1
}
cleanup() {
  cleanup_uncertain=0
  if [ "$db_attempted" -eq 1 ]; then cleanup_owned container "$db_name" || cleanup_uncertain=1; fi
  if [ "$scan_attempted" -eq 1 ]; then cleanup_owned container "$scan_name" || cleanup_uncertain=1; fi
  if [ "$image_attempted" -eq 1 ]; then cleanup_owned image "$scan_image" || cleanup_uncertain=1; fi
  if [ "$cleanup_uncertain" -eq 0 ]; then
    rm -rf "$scan_dir"
  else
    printf '%s\n' "Retained scanner workspace for diagnosis: $scan_dir" >&2
    return 1
  fi
}
trap 'scan_exit=$?; if cleanup; then :; elif [ "$scan_exit" -eq 0 ]; then scan_exit=1; fi; exit "$scan_exit"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$scan_dir/cache"
# Match the host ordinary user so native Linux build clients can read the DB;
# don't rely on macOS VM file sharing's UID mapping or world-writable cache directories.
chmod 0700 "$scan_dir/cache"
printf '%s\n' 'Exporting owned candidate image...' >&2
run_bounded 120 docker image save -o "$scan_dir/image.tar" "$image"
db_attempted=1
run_bounded 240 docker run --rm --name "$db_name" --label "happy.scan.owner=$scan_name" --read-only --cap-drop ALL --security-opt no-new-privileges \
  --user "$scan_uid:$scan_gid" --tmpfs "/tmp:rw,noexec,nosuid,size=512m,uid=$scan_uid,gid=$scan_gid" \
  --mount "type=bind,src=$scan_dir/cache,dst=/cache" "$scanner" image \
  --disable-telemetry --cache-dir /cache --download-db-only --no-progress --timeout 3m
cat > "$scan_dir/Dockerfile" <<EOF
FROM $scanner
LABEL happy.scan.owner="$scan_name"
COPY --chown=10001:10001 cache/ /cache/
COPY --chown=10001:10001 image.tar /input/image.tar
USER 10001:10001
EOF
# Image-local DB/archive avoids macOS VM file sharing host-file mmap/exec stalls.
image_attempted=1
run_bounded 120 docker build --network none -t "$scan_image" "$scan_dir" >&2
scan_attempted=1
run_bounded 180 docker run --rm --name "$scan_name" --label "happy.scan.owner=$scan_name" --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --user 10001:10001 --memory 1g --pids-limit 64 \
  --tmpfs /tmp:rw,noexec,nosuid,size=512m,uid=10001,gid=10001 "$scan_image" image \
  --disable-telemetry --cache-dir /cache --cache-backend memory --skip-db-update \
  --offline-scan --pkg-types os --scanners vuln --input /input/image.tar \
  --format json --no-progress --timeout 2m > "$report"
python3 - "$report" <<'PY'
import collections,json,sys
report=json.load(open(sys.argv[1]))
items=[v for result in report.get('Results',[]) for v in result.get('Vulnerabilities',[])]
print('OS CVE findings:',dict(collections.Counter(v['Severity'] for v in items)))
fixable=[v for v in items if v['Severity'] in ('HIGH','CRITICAL') and v.get('FixedVersion')]
print('Fixable High/Critical findings:',len(fixable))
# Do not discard unfixed findings; the full JSON remains the source of truth.
sys.exit(1 if fixable else 0)
PY
