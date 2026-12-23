"""Disposable launcher regression; fake binary, no network or real credentials."""
from pathlib import Path
import os
import shutil
import signal
import subprocess
import tempfile

launcher = Path(__file__).resolve().with_name("start-preview.command")
with tempfile.TemporaryDirectory(prefix="happy-launcher-check-") as temporary:
    root = Path(temporary)
    package = root / "package"
    package.mkdir()
    shutil.copyfile(launcher, package / "start-preview.command")
    fake = package / "happy"
    fake.write_text("""#!/bin/sh
while [ "$#" -gt 0 ]; do
  if [ "$1" = -data ]; then shift; task_fixture_data=$1; fi
  shift
done
printf '%s' '{"writeBlocked":false,"snapshots":[]}' > "$task_fixture_data/state.json"
exec /bin/sleep 30
""")
    fake.chmod(0o700)
    for trailing_slash in (False, True):
        base = root / ("slash" if trailing_slash else "no-slash")
        base.mkdir()
        sentinel = base / "keep-user-file"
        sentinel.write_text("preserve unrelated file")
        environment = os.environ.copy()
        environment["TMPDIR"] = str(base) + ("/" if trailing_slash else "")
        declined = subprocess.run(["sh", str(package / "start-preview.command")], input="NO\n", capture_output=True, text=True, env=environment, timeout=3)
        assert declined.returncode == 0 and list(base.iterdir()) == [sentinel], "decline must create nothing"
        process = subprocess.Popen(["sh", str(package / "start-preview.command")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=environment)
        try:
            try:
                process.communicate(b"START\n", timeout=2)
                raise AssertionError("fixture should remain running until explicit stop")
            except subprocess.TimeoutExpired:
                process.send_signal(signal.SIGTERM)
                output, _ = process.communicate(timeout=4)
            assert process.returncode == 0, "launcher did not shut down cleanly"
            assert "体验结束".encode() in output, "fixture never reached ready state"
            assert not list(root.rglob("state.json")), "temporary product data survived shutdown"
            assert list(base.iterdir()) == [sentinel], "data cleanup missed or removed unrelated file: " + repr([entry.name for entry in base.iterdir()])
            assert sentinel.read_text() == "preserve unrelated file"
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()
print("PASS: decline creates nothing; START+TERM cleans data with/without trailing TMPDIR slash; unrelated files preserved")
