#!/usr/bin/env python3
"""Check Docker core dependency-stage local replacements without a container.
This is not an image build or runtime qualification.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
dockerfile = (root / "Dockerfile").read_text()
ignore = (root / ".dockerignore").read_text().splitlines()
frontend = dockerfile.split(" AS frontend\n", 1)[1].split("FROM --platform", 1)[0]
for test_input in ('internal/core/service_bulk_stop.go', 'internal/server/oidc_callback_page.go'):
    assert f"COPY {test_input} /build/{test_input}" in frontend, "frontend test input absent: " + test_input
replacements = re.findall(r"=>\s+(\./[^\s]+)", (root / "go.mod").read_text())
assert replacements, "expected local replacement regression fixture"
core = dockerfile.split(" AS source-product\n", 1)[1].split("RUN go mod download", 1)[0]
with tempfile.TemporaryDirectory(prefix="happy-docker-core-") as tmp:
    stage = Path(tmp)
    for name in ("go.mod", "go.sum"):
        shutil.copyfile(root / name, stage / name)
    for line in core.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[0] == "COPY" and (root / fields[1]).is_dir():
            source = fields[1].rstrip("/")
            assert "!" + source + "/" in ignore and "!" + source + "/**" in ignore, "Docker context excludes " + source
            shutil.copytree(root / source, stage / fields[2])
    result = subprocess.run([os.environ.get("GO", "go"), "list", "-mod=readonly", "-m", "github.com/fclairamb/ftpserverlib", "github.com/go-filesystems/smb"], cwd=stage, capture_output=True, text=True)
    print(result.stdout, end="")
    print(result.stderr, end="")
    assert result.returncode == 0, "Docker dependency stage cannot resolve local module"
    assert "github.com/go-filesystems/smb v0.22.0 => ./third_party/smb" in result.stdout.splitlines(), "SMB pin missing"
    for path in replacements:
        assert (stage / path / "go.mod").is_file(), "local module missing before download: " + path
        subprocess.run([os.environ.get("GO", "go"), "mod", "edit", "-json"], cwd=stage / path, check=True, stdout=subprocess.DEVNULL)
print("PASS: real Go module resolution using Docker dependency-stage copies; no image execution")
