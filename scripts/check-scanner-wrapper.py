"""Offline helper regression: own short-lived child and mocked Docker only."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

source = (Path(__file__).resolve().parent / 'scan-docker-os.sh').read_text()
body = source.split("<<'PYRUN'\n", 1)[1].split('\nPYRUN', 1)[0]
started = time.monotonic()
result = subprocess.run([sys.executable, '-', '0', sys.executable, '-c',
                         'import time; time.sleep(10)'], input=body, text=True,
                        capture_output=True, timeout=8)
assert result.returncode == 124 and time.monotonic()-started < 7

functions = source[source.index('cleanup_owned() {'):source.index("trap 'scan_exit=")]
with tempfile.TemporaryDirectory(prefix='happy-scanner-unit-') as directory:
    environment = os.environ.copy()
    environment['HAPPY_SCANNER_UNIT'] = directory
    script = '''set -eu
scan_name=happy-scanner-owned-unit
scan_dir="$HAPPY_SCANNER_UNIT/retained"
mkdir "$scan_dir"
fake_owner=someone-else
fake_rm_fail=0
fake_missing=0
run_bounded() {
  shift
  [ "$1" = docker ]; shift
  if [ "$2" = inspect ]; then
    if [ "$fake_missing" -eq 1 ]; then echo 'No such object' >&2; return 1; fi
    printf '%s\\n' "$fake_owner"; return 0
  fi
  [ "$2" = rm ]
  printf '%s\\n' "$*" >> "$HAPPY_SCANNER_UNIT/calls"
  return "$fake_rm_fail"
}
''' + functions + '''
if cleanup_owned container "$scan_name-db"; then exit 1; fi
[ ! -e "$HAPPY_SCANNER_UNIT/calls" ]
fake_owner="$scan_name"
cleanup_owned container "$scan_name-db"
grep 'container rm -f' "$HAPPY_SCANNER_UNIT/calls" >/dev/null
fake_rm_fail=1
if cleanup_owned container "$scan_name-db"; then exit 1; fi
fake_missing=1
cleanup_owned container "$scan_name-db"
fake_missing=0
db_name="$scan_name-db"
db_attempted=1
scan_attempted=0
image_attempted=0
if cleanup; then exit 1; fi
[ -d "$scan_dir" ]
'''
    checked = subprocess.run(['sh', '-c', script], env=environment,
                             capture_output=True, text=True, timeout=5)
    assert checked.returncode == 0, checked.stderr
print('PASS: owned child deadline; unknown owner never removed; absent resource accepted; failed removal reported and workspace retained (mock Docker only)')
