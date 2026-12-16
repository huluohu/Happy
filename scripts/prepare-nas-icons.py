#!/usr/bin/env python3
"""Prepare unapproved DSM and fnOS --icons inputs from Happy's bundled logo.

Linux with /usr/bin/inkscape 1.x, Python 3.11+, Pillow and renameat2.
Inspect the PNGs before using the output directory for both stages.
For fnOS review ICON.PNG and ICON_256.PNG hashes independently before
passing --icon-sha256 and --large-icon-sha256. Renderer versions can change
the encoded bytes. This command neither approves nor packages the inputs.
"""
import argparse
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile

LOGO = Path(__file__).resolve().parents[1] / "web/public/brand/logos/qilin-primary.svg"
LOGO_SHA256 = "541b926b82fe821f0708ffdcea30a50bdb3f531ffce5ce6718eeec763bc4f564"
SIZES = {64: ("PACKAGE_ICON.PNG",), 80: ("ICON.PNG",), 256: ("PACKAGE_ICON_256.PNG", "ICON_256.PNG")}


def validate(data, size):
    from PIL import Image
    with Image.open(io.BytesIO(data), formats=["PNG"]) as image:
        if image.size != (size, size) or image.mode != "RGBA" or image.is_animated:
            raise ValueError("expected one RGBA package icon at the requested dimensions")
        image.verify()
    with Image.open(io.BytesIO(data), formats=["PNG"]) as image:
        if image.getextrema()[3] != (0, 255):
            raise ValueError("expected both transparent canvas and opaque artwork")


def prepare(output):
    if os.path.lexists(output):
        raise FileExistsError("choose a new output directory")
    parent = output.parent
    if not output.is_absolute() or parent.resolve(strict=True) != parent or parent.stat().st_mode & 0o022:
        raise ValueError("use a private canonical absolute parent")
    # Only this reviewed, self-contained path-only SVG may reach the renderer.
    source = LOGO.read_bytes()
    if hashlib.sha256(source).hexdigest() != LOGO_SHA256:
        raise ValueError("Happy artwork changed; review the new source first")
    hashes = {}
    with tempfile.TemporaryDirectory(dir=parent) as temp:
        env = {"HOME": temp, "TMPDIR": temp, "PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}
        pending = Path(temp) / "icons"
        pending.mkdir(mode=0o700)
        # Inkscape 1.2's --pipe truncates some multibyte UTF-8 input
        # without failing. Render the exact pinned bytes via its file reader.
        artwork = Path(temp) / "qilin.svg"
        with artwork.open("xb") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(source)
        if artwork.read_bytes() != source:
            raise ValueError("artwork readback failed")
        for size, names in SIZES.items():
            data = subprocess.run([
                "/usr/bin/inkscape", str(artwork), "--export-type=png", "--export-filename=-",
                "--export-area-page", "--export-background-opacity=0",
                f"--export-width={size}", f"--export-height={size}"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, check=True, timeout=30, cwd=temp, env=env).stdout
            validate(data, size)
            for name in names:
                path = pending / name
                with path.open("xb") as file:
                    os.fchmod(file.fileno(), 0o644)
                    file.write(data)
                if path.read_bytes() != data:
                    raise ValueError("icon readback failed")
                hashes[name] = hashlib.sha256(data).hexdigest()
        rename = ctypes.CDLL(None, use_errno=True).renameat2
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        if rename(-100, os.fsencode(pending), -100, os.fsencode(output), 1):  # RENAME_NOREPLACE
            raise OSError(ctypes.get_errno(), "cannot publish new icon directory")
    return {"sourceSHA256": LOGO_SHA256, "sha256": hashes}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new absolute --icons directory")
    try:
        print(json.dumps(prepare(parser.parse_args().output), sort_keys=True))
    except (OSError, ValueError, ImportError, AttributeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"icon preparation failed: {error}\n")
