"""Private candidate: send one bounded callback to one reviewed local container."""

import re
import subprocess

_HEX = re.compile(r"[0-9a-f]{64}", re.ASCII)
_PROJECT = re.compile(r"[a-z0-9][a-z0-9_-]{0,58}", re.ASCII)
_START = re.compile(r"20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z", re.ASCII)
_APPROVED_CALLBACK = re.compile(r"http://127\.0\.0\.1:([1-9][0-9]{3,4})(/[A-Za-z0-9._~/-]+)", re.ASCII)
_RESULTS = {b"received\n": "received", b"declined\n": "declined",
            b"invalid\n": "invalid", b"inactive\n": "inactive"}


def valid_callback(url):
    m = _APPROVED_CALLBACK.fullmatch(url)
    return bool(m and int(m[1]) <= 65535 and m[2] != "/" and
                all(c not in ("", ".", "..") for c in m[2][1:].split("/")))


def checked_engine_session(observed, selected):
    """Called with exact fields from Docker inspect, not from a public request."""
    if not isinstance(observed, dict) or set(observed) != {
        "id", "image", "project", "service", "user", "running", "started",
        "readOnly", "privileged", "health",
    } or not isinstance(selected, dict) or set(selected) != {"id", "image", "project", "started"}:
        return False
    container, image, project, started = (selected[k] for k in ("id", "image", "project", "started"))
    if not all(isinstance(s, str) for s in (container, image, project, started)):
        return False
    return bool(_HEX.fullmatch(container) and image.startswith("sha256:") and _HEX.fullmatch(image[7:])
                and _PROJECT.fullmatch(project) and _START.fullmatch(started)
                and all(observed[k] == selected[k] for k in selected)
                and observed["service"] == "happy" and observed["user"] == "10001:10001"
                and observed["running"] is True and observed["readOnly"] is True
                and observed["privileged"] is False and observed["health"] == "healthy")


def transfer_callback(inspect, invoke, selected, callback, query):
    """Inputs are injected for owned tests; output is one fixed untrusted outcome."""
    if not isinstance(callback, str) or not valid_callback(callback) or not isinstance(query, bytes) or not (
        1 <= len(query) <= 12000 and all(33 <= byte <= 126 and byte != 35 for byte in query)
    ):
        return "invalid"
    try:
        if not checked_engine_session(inspect(), selected):
            return "inactive"
        # No shell, TTY or query parameter in argv. Neither return code nor
        # arbitrary command output can authorize a provider token exchange.
        argv = ["exec", "--interactive", "--user", "10001:10001", selected["id"],
                "/usr/local/bin/happy", "baidu-container-callback-in", callback]
        outcome = invoke(argv, query)
        if not checked_engine_session(inspect(), selected):
            return "inactive"
    except (OSError, ValueError, subprocess.SubprocessError):
        return "inactive"
    return _RESULTS.get(outcome, "inactive") if isinstance(outcome, bytes) else "inactive"
