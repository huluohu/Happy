"""Export a verified, already-built single-architecture image for offline NAS staging."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys


def require(ok, message):
    if not ok:
        raise ValueError(message)


def inspect(tag, args):
    info = subprocess.run(["docker", "image", "inspect", tag], check=True,
                          capture_output=True, timeout=30)
    images = json.loads(info.stdout)
    require(isinstance(images, list) and len(images) == 1,
            "expected one local image for the exact Happy tag")
    image = images[0]
    require(image["Id"] == args.image_id, "local tag does not match the expected image ID")
    require(image["Os"] == "linux" and image["Architecture"] == args.arch,
            "local image does not match the expected platform")
    require(image["Config"]["Labels"]["org.opencontainers.image.revision"] == args.revision,
            "local image does not match the expected revision label")


def export(args):
    require(re.fullmatch(r"[a-f0-9]{40}", args.revision), "revision must be a full commit SHA")
    require(re.fullmatch(r"sha256:[a-f0-9]{64}", args.image_id), "expected an exact sha256 image ID")
    tag = "happy-private:" + args.revision
    output = args.output.absolute()
    require(".." not in output.parts and not any(p.is_symlink() for p in (output, *output.parents)),
            "invalid or symlinked output path")
    parent = output.parent.stat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid() and not parent.st_mode & 0o022,
            "output parent must be owned by you and not writable by group or others")
    output.mkdir(mode=0o700)
    try:
        inspect(tag, args)
        archive = output / "happy-image.tar"
        platform = [] if args.legacy_single_platform else ["--platform", "linux/" + args.arch]
        subprocess.run(["docker", "image", "save", *platform, "--output", str(archive), tag],
                       check=True, capture_output=True, timeout=900)
        state = archive.lstat()
        require(stat.S_ISREG(state.st_mode) and state.st_size > 0, "export did not create a regular archive")
        archive.chmod(0o600)
        with archive.open("rb") as stream:
            archive_hash = hashlib.file_digest(stream, "sha256").hexdigest()
        verify = Path(__file__).with_name("verify-nas-image.py")
        status = subprocess.run([sys.executable, "-B", str(verify), "--archive", str(archive),
                                 "--sha256", archive_hash, "--image-id", args.image_id,
                                 "--revision", args.revision, "--arch", args.arch],
                                check=True, capture_output=True, timeout=900)
        report = json.loads(status.stdout)
        require(report["repo_tags"] == [tag], "archive does not retain the exact local Happy tag")
        inspect(tag, args)
        report.update(archive_file=archive.name, archive_bytes=state.st_size,
                      qualification="Host export only; NAS import and lifecycle have not been run.")
        record = output / "export.json"
        with record.open("x", encoding="utf-8") as f:
            json.dump(report, f, indent=2, sort_keys=True)
            f.write("\n")
        record.chmod(0o600)
        return report
    except BaseException:
        # Only this newly created private output directory belongs to the tool.
        shutil.rmtree(output)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--image-id", required=True, help="immutable ID from the tested target image")
    parser.add_argument("--arch", required=True, choices=("amd64", "arm64"))
    parser.add_argument("--revision", required=True)
    parser.add_argument("--legacy-single-platform", action="store_true",
                        help="omit API 1.48+ flag only for a known single-platform local tag")
    args = parser.parse_args()
    try:
        print(json.dumps(export(args), sort_keys=True))
    except subprocess.CalledProcessError as error:
        stage = "archive preflight" if error.cmd[0] == sys.executable else "Docker " + error.cmd[2]
        parser.exit(1, f"NAS export failed during {stage} (exit {error.returncode}); no bundle retained\n")
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"NAS export failed: {error}\n")


if __name__ == "__main__":
    main()
