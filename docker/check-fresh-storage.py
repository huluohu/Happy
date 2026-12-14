#!/usr/bin/env python3
"""Read-only local Engine check for the initial split installation, including CA-only reconciliation."""
from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys

storage = runpy.run_path(str(Path(__file__).with_name("upgrade-storage-local.py")))
need = storage["need"]
IMAGE_FIELDS = '[{{json .Id}},{{json .Config.User}},{{json .Os}},{{json .Architecture}},{{json .Config.Entrypoint}}]'
FIELDS = ('{{json .Name}} {{json .Driver}} {{json .Scope}} {{json (not .Options)}} '
          '{{json (index .Labels "com.docker.compose.project")}} '
          '{{json (index .Labels "com.docker.compose.volume")}} {{json .CreatedAt}}')


def media_selection(directory, image, pair):
    need(storage["PAIR"].IMAGES.fullmatch(image) and storage["PAIR"].IDS.fullmatch(pair),
         "invalid_image_selection")
    root = storage["host_identity"](directory)
    # O_PATH does not require reading a private 10001-owned file directory.
    fd = os.open(directory, os.O_DIRECTORY | os.O_PATH | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        ids = [line.split()[1] for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
               if line.startswith("mnt_id:")]
        need(len(ids) == 1 and ids[0].isdigit() and int(ids[0]) > 0
             and root == (st.st_dev, st.st_ino) == storage["host_identity"](directory)
             and not os.fstatvfs(fd).f_flag & os.ST_RDONLY, "unverified_media_root")
        binding = [directory, image, pair, root, os.stat("/proc/self/ns/mnt").st_ino, ids[0]]
        return sha256(json.dumps(binding).encode()).hexdigest(), f"{st.st_dev}:{st.st_ino}"
    finally:
        os.close(fd)


def verify_image(raw, image, arch):
    # This is an observation, not evidence that any particular load succeeded.
    need(0 < len(raw) <= 1024 and storage["PAIR"].IMAGES.fullmatch(image)
         and arch in ("amd64", "arm64")
         and storage["PAIR"].read_json(raw) == [image, "10001:10001", "linux", arch, ["/usr/local/bin/happy"]],
         "local_image_not_confirmed")


def verify(project, phase, session, execute=storage["run"], *, selection, arch=None):
    need(storage["PROJECT"].fullmatch(project) and phase in ("probe", "first", "record", "next", "reconcile"), "invalid_project_or_phase")
    # The old probe remains available for planning without a loaded image.
    need((arch is None and phase == "probe") or arch in ("amd64", "arm64"), "expected_approved_architecture")
    docker, env = storage["docker_connection"](execute)

    def call(*args):
        return execute([*docker, *args], env, 10)

    engine = storage["engine_identity"](call)
    # Keep the fixed four fields of the CA receipt; a pre-binding proof
    # cannot select a new file root, image or application volume.
    digest, media = media_selection(*selection)
    observed = f"{docker[-1]} {engine}:{digest} {project}:{media}"
    target = session.rpartition(" ")[0] if phase in ("next", "reconcile") else session
    need(target == ("" if phase == "probe" else observed), "installation_target_changed")
    if arch is not None:
        # media_selection checked this full config ID before any image lookup.
        image = selection[1]
        verify_image(call("image", "inspect", "--format", IMAGE_FIELDS, image), image, arch)
    volume = project + "_happy_data"
    if phase in ("probe", "first", "reconcile"):
        # Never infer absence from a failed inspect. Include stopped containers.
        need(not call("ps", "--all", "--quiet", "--filter", "label=com.docker.compose.project=" + project),
             "existing_project")
    if phase == "reconcile":
        need(not call("ps", "--all", "--quiet", "--filter", "volume=" + volume), "volume_in_use")
    if phase in ("probe", "first"):
        names = call("volume", "ls", "--quiet", "--filter", "name=" + volume).decode().splitlines()
        need(all(storage["PAIR"].VOLUME.fullmatch(n) for n in names) and volume not in names, "existing_volume")
    else:
        # After the first import Compose owns a normal project-local volume.
        # Select only role fields, not other labels or option values.
        expected = " ".join(map(json.dumps, (volume, "local", "local", True, project, "happy_data")))
        fields = call("volume", "inspect", "--format", FIELDS, volume).decode().rstrip("\n")
        values, _, raw = fields.rpartition(" ")
        need(values == expected, "unexpected_state_volume")
        # Local volumes expose no immutable ID. Detect changed creation times;
        # this cannot detect a same-name recreation within one timestamp tick.
        created = json.loads(raw)
        stamp = datetime.fromisoformat(created)
        need(stamp.tzinfo is not None and stamp.year >= 1970, "unknown_volume_creation")
        observed += " " + created
        need(phase == "record" or session == observed, "state_volume_changed")
    need(storage["engine_identity"](call) == engine, "engine_changed")
    need(media_selection(*selection) == (digest, media), "media_selection_changed")
    return observed if phase in ("probe", "record") else docker[-1]


if __name__ == "__main__":
    try:
        if len(sys.argv) == 7 and sys.argv[2] == "probe":
            print("Planning only: local image not checked.", file=sys.stderr)
            arch = None
        elif len(sys.argv) == 8 and sys.argv[7] in ("amd64", "arm64"):
            arch = sys.argv[7]
        else:
            sys.exit("Stopped: append the approved architecture (amd64 or arm64) from "
                     "pin-docker-native.py --inspect-before-load. Do not infer it from this host.")
        print(verify(*sys.argv[1:4], selection=sys.argv[4:7], arch=arch))
    except (ValueError, TypeError, KeyError, IndexError, AttributeError, OSError, subprocess.SubprocessError, RecursionError):
        sys.exit("Stopped: verify local Engine, fresh project, image and both storage roots. Never initialize an existing installation.")
