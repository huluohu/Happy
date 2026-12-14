#!/usr/bin/env python3
"""Read-only local Engine check for the initial split installation, including CA-only reconciliation."""
from datetime import datetime
import json
from pathlib import Path
import runpy
import subprocess
import sys

storage = runpy.run_path(str(Path(__file__).with_name("upgrade-storage-local.py")))
need = storage["need"]
FIELDS = ('{{json .Name}} {{json .Driver}} {{json .Scope}} {{json (not .Options)}} '
          '{{json (index .Labels "com.docker.compose.project")}} '
          '{{json (index .Labels "com.docker.compose.volume")}} {{json .CreatedAt}}')


def verify(project, phase, session, execute=storage["run"]):
    need(storage["PROJECT"].fullmatch(project) and phase in ("probe", "first", "record", "next", "reconcile"), "invalid_project_or_phase")
    docker, env = storage["docker_connection"](execute)

    def call(*args):
        return execute([*docker, *args], env, 10)

    engine = storage["engine_identity"](call)
    observed = " ".join((docker[-1], engine, project))
    target = session.rpartition(" ")[0] if phase in ("next", "reconcile") else session
    need(target == ("" if phase == "probe" else observed), "installation_target_changed")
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
    return observed if phase in ("probe", "record") else docker[-1]


if __name__ == "__main__":
    try:
        need(len(sys.argv) == 4, "expected_project_phase_session")
        print(verify(*sys.argv[1:]))
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError, RecursionError):
        sys.exit("Stopped: verify local Engine, fresh project and state volume. Never initialize an existing installation.")
