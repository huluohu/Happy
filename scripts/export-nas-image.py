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


def socket_identity(path):
    st = path.lstat()
    require(stat.S_ISSOCK(st.st_mode), "Docker Unix endpoint is not a socket")
    return st.st_dev, st.st_ino


def local_docker():
    host, context = (os.environ.get(k) for k in ("DOCKER_HOST", "DOCKER_CONTEXT"))
    require(not (host and context), "choose one local Docker host or context")
    env = {k: v for k, v in os.environ.items() if k not in (
        "DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH")}
    if not host:
        if context:
            require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}", context),
                    "invalid Docker context name")
        command = ["docker", "context", "inspect", "--format", "{{json .Endpoints.docker.Host}}"]
        if context:
            command.append(context)
        raw = subprocess.run(command, check=True, capture_output=True, env=env, timeout=10).stdout
        require(len(raw) <= 4096, "unrecognized Docker context")
        host = json.loads(raw)
    require(isinstance(host, str) and host.startswith("unix:///"),
            "NAS export requires a local Unix Docker socket")
    path = Path(host.removeprefix("unix://"))
    require(path.is_absolute() and path != Path("/") and path.parts[0] == "/"
            and ".." not in path.parts and host == "unix://" + str(path)
            and not any(c in str(path) for c in "\r\n\x00"), "invalid Docker Unix socket path")
    path = path.resolve(strict=True)

    expected = socket_identity(path)
    pinned = "unix://" + str(path)
    def call(args, timeout):
        require(socket_identity(path) == expected, "Docker Unix endpoint changed")
        result = subprocess.run(["docker", "--host", pinned, *args], check=True,
                                capture_output=True, env=env, timeout=timeout)
        require(socket_identity(path) == expected, "Docker Unix endpoint changed")
        return result

    return call


def inspect(tag, args, call):
    info = call(["image", "inspect", tag], 30)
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
    require(".." not in output.parts and not os.path.lexists(output)
            and not any(p.is_symlink() for p in output.parents),
            "invalid or symlinked output path")
    parent = output.parent.stat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid() and not parent.st_mode & 0o022,
            "output parent must be owned by you and not writable by group or others")
    call = local_docker()
    output.mkdir(mode=0o700)
    try:
        inspect(tag, args, call)
        archive = output / "happy-image.tar"
        platform = [] if args.legacy_single_platform else ["--platform", "linux/" + args.arch]
        call(["image", "save", *platform, "--output", str(archive), tag], 900)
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
        inspect(tag, args, call)
        report.update(archive_file=archive.name, archive_bytes=state.st_size, docker_transport="local-unix",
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
        stage = ("archive preflight" if error.cmd[0] == sys.executable else
                 "Docker image save" if "save" in error.cmd else "Docker local preflight")
        parser.exit(1, f"NAS export failed during {stage} (exit {error.returncode}); no bundle retained\n")
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"NAS export failed: {error}\n")


if __name__ == "__main__":
    main()
