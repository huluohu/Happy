#!/usr/bin/env python3
"""Drive the default Compose deployment through its first run on the real Docker Engine.

The script starts a throwaway project from compose.yaml with a dedicated file
directory, completes the one-time setup over HTTPS the way a browser does, and
proves that the account and the file library survive a full stop and start.
File directories that hold the wrong content must be refused before the
service starts. Nothing is built; the image under test must exist locally or
be pullable. Secrets (the setup code and the password) are never printed.
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ROOT / "compose.yaml"
CODE = re.compile(r"Happy first run setup code: ([A-Z2-7]{8}(?:-[A-Z2-7]{8}){3})")
STATE = "/var/lib/happy"
MEDIA = "/var/lib/happy-storage"
LIBRARY = "private-files-v1"
# On Docker engines that run inside a VM (OrbStack, Docker Desktop) a bind from
# the host desktop has emulated ownership and the VM's own /var/lib may be a
# synthetic overlay without immediate directory-readback coherence. The
# engine's data filesystem is a real one: create the file directories there.
ENGINE_STORAGE_PARENT = "/var/lib/docker/volumes"
WORDS = ("amber", "basalt", "cinder", "delta", "ember", "fjord", "garnet", "harbor",
         "inlet", "juniper", "kelp", "lagoon", "marble", "nectar", "orchid", "pebble",
         "quarry", "ribbon", "saffron", "timber", "umber", "velvet", "willow", "zephyr")


class Failure(Exception):
    """A named check failed; the name is the only thing reported."""


def need(condition, code):
    if not condition:
        raise Failure(code)


def setup_code(logs):
    """Return the plain setup code printed by the service log, or None."""
    found = CODE.search(logs)
    return found.group(1).replace("-", "") if found else None


def passphrase():
    # Four unrelated words and a digit run: long, and not in any common-password list.
    return "-".join(secrets.choice(WORDS) for _ in range(4)) + str(secrets.randbelow(90) + 10)


def claim_payload(ticket, username, display, password):
    """Serialize a setup claim; refuse shapes the service would refuse anyway."""
    if not re.fullmatch(r"[A-Z2-7]{32}", ticket) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{2,47}", username) \
            or not display.strip() or len(display) > 80 or not 15 <= len(password) <= 128:
        raise Failure("invalid_claim")
    body = json.dumps({"ticket": ticket, "username": username, "displayName": display,
                       "password": password, "confirm": password}).encode()
    need(len(body) <= 4096, "invalid_claim")
    return body


def field(status, raw, name):
    """Return one string field of a single-field JSON response, or None."""
    if status != 200:
        return None
    try:
        value = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(value, dict) or set(value) != {name} or not isinstance(value[name], str):
        return None
    return value[name]


class Client:
    """A browser-like client that trusts only the CA generated for this instance."""

    def __init__(self, port, ca):
        self.port, self.origin = port, "https://localhost:%d" % port
        self.context = ssl.create_default_context(cafile=ca)
        self.cookies = {}
        self.last = ""

    def request(self, method, path, body=None, extra=None, timeout=10):
        connection = http.client.HTTPSConnection("localhost", self.port, context=self.context, timeout=timeout)
        headers = dict(extra or {})
        if self.cookies:
            headers["Cookie"] = "; ".join("%s=%s" % item for item in self.cookies.items())
        if method != "GET":
            headers["Origin"] = self.origin
        if body is not None and not any(name.lower() == "content-type" for name in headers):
            headers["Content-Type"] = "application/json"
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            # The application bundle is several megabytes; read it whole.
            raw = response.read(64 << 20)
            for name, value in response.getheaders():
                if name.lower() == "set-cookie":
                    pair = value.split(";", 1)[0]
                    if "=" in pair:
                        self.cookies[pair.partition("=")[0]] = pair.partition("=")[2]
            return response.status, raw
        finally:
            connection.close()

    def poll(self, path, name, expected, timeout=90):
        """Repeat a GET until its single field equals expected; False on timeout."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                if field(*self.request("GET", path), name) == expected:
                    return True
            except (OSError, ssl.SSLError, http.client.HTTPException) as error:
                # The exception type and text name the transport problem; they never hold a secret.
                self.last = type(error).__name__ + ": " + str(error)[:160]
            time.sleep(0.5)
        return False


class Deployment:
    def __init__(self, args):
        self.args = args
        self.base = args.project or "happy-first-run-" + secrets.token_hex(4)
        self.project = self.base
        self.port = str(args.port)
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith(("COMPOSE_", "HAPPY_")) and k not in ("DOCKER_HOST", "DOCKER_CONTEXT")}
        self.env.update(COMPOSE_DISABLE_ENV_FILE="1", HAPPY_IMAGE=args.image, HAPPY_PORT=self.port,
                        HAPPY_STORAGE_SUBNET=args.subnet, HAPPY_PULL_POLICY=args.pull_policy)
        self.storage, self.work, self.ca = None, None, None
        self.files = Path(tempfile.mkdtemp(prefix="happy-first-run-"))

    def docker(self, *arguments, timeout=180):
        result = subprocess.run(["docker", *arguments], env=self.env, capture_output=True, timeout=timeout)
        need(result.returncode == 0, "docker_" + arguments[0] + "_failed: "
             + result.stderr.decode(errors="replace")[-300:].strip())
        return result.stdout

    def compose(self, *arguments, check=True, timeout=240):
        result = subprocess.run(["docker", "compose", "--project-directory", str(ROOT), "-p", self.project,
                                 "-f", str(COMPOSE), *arguments],
                                env=self.env, capture_output=True, timeout=timeout)
        if check:
            need(result.returncode == 0, "compose_" + arguments[0] + "_failed: "
                 + result.stderr.decode(errors="replace")[-400:].strip())
        return result

    def shell(self, script, *, storage=None, engine_parent=False, readonly=True):
        """Run a shell in the image beside the file directory, or beside the engine's /var/lib."""
        if engine_parent:
            mount = "type=bind,src=%s,dst=%s" % (self.args.engine_storage_parent, "/parent")
        else:
            mount = "type=bind,src=%s,dst=/storage%s" % (storage, ",ro" if readonly else "")
        result = subprocess.run(["docker", "run", "--rm", "--network", "none", "--user", "0:0",
                                 "--cap-drop", "ALL", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER",
                                 "--cap-add", "CHOWN", "--cap-add", "DAC_READ_SEARCH",
                                 "--security-opt", "no-new-privileges:true", "--mount", mount,
                                 "--entrypoint", "/bin/sh", self.args.image, "-c", script],
                                env=self.env, capture_output=True, timeout=120)
        need(result.returncode == 0, "engine_shell_failed: " + result.stderr.decode(errors="replace")[-300:].strip())
        return result.stdout.decode()

    def create_storage(self):
        """A dedicated, empty directory: on the host, or inside the engine VM when asked."""
        if self.work:
            self.work.cleanup()
        if self.args.engine_storage:
            self.storage = "%s/%s-files" % (self.args.engine_storage_parent, self.project)
            # Only the directory is created; its owner and mode are the init step's job.
            self.shell("mkdir /parent/" + os.path.basename(self.storage), engine_parent=True)
        else:
            self.work = tempfile.TemporaryDirectory(prefix="happy-first-run-")
            self.storage = self.work.name
        self.env["HAPPY_STORAGE_DIR"] = self.storage
        need(self.list_storage() == [], "storage_not_empty_at_start")

    def list_storage(self):
        if self.args.engine_storage:
            return sorted(self.shell("ls -A /storage", storage=self.storage).split())
        return sorted(os.listdir(self.storage))

    def storage_mode(self):
        path = "/storage" if self.args.engine_storage else self.storage
        if self.args.engine_storage:
            return self.shell("stat -c '%u %g %a' " + path, storage=self.storage).split()
        info = os.stat(self.storage)
        return [str(info.st_uid), str(info.st_gid), oct(stat.S_IMODE(info.st_mode))[2:]]

    def container(self, service):
        ids = self.compose("ps", "--all", "--quiet", service).stdout.decode().split()
        need(len(ids) == 1, "container_missing_" + service)
        return ids[0]

    def state(self, service):
        """status, exit code and restart count of the service's only container."""
        return self.docker("inspect", "--format", "{{.State.Status}} {{.State.ExitCode}} {{.RestartCount}}",
                           self.container(service)).decode().split()

    def health(self, service):
        return self.docker("inspect", "--format", "{{.State.Health.Status}}",
                           self.container(service)).decode().strip()

    def wait_healthy(self, service, timeout=90):
        """The image's probe runs every ten seconds with a start period; wait for it after a restart."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.health(service) == "healthy":
                return True
            time.sleep(1)
        return False

    def up(self):
        self.compose("up", "--detach", "--wait", "--wait-timeout", "120")

    def logs(self, service):
        return self.compose("logs", "--no-log-prefix", service).stdout.decode(errors="replace")

    def private_files(self):
        """List the application directory as the service sees it; every first-run file is private to it."""
        listing = self.docker("exec", self.container("happy"), "sh", "-c",
                              "stat -c '%a %u %g %n' " + STATE + "/* " + STATE + "/.[!.]* 2>/dev/null; true").decode()
        entries = {line.split()[3]: line.split()[:3] for line in listing.splitlines() if len(line.split()) == 4}
        for name in ("management-ca.pem", "management-tls.json", "password-policy.json"):
            need(["600", "10001", "10001"] == entries.get(STATE + "/" + name), name + "_not_private")
        need(STATE + "/first-run-owner-input" not in entries, "owner_input_left_behind")
        return entries

    def public_ca(self):
        """Copy the generated public CA out once per project lifetime."""
        if self.ca is None:
            self.ca = str(self.files / "management-ca.pem")
            self.docker("cp", self.container("happy") + ":" + STATE + "/management-ca.pem", self.ca)
            self.private_files()
        return self.ca

    def client(self):
        return Client(int(self.port), self.public_ca())

    def login(self, username, password):
        client = self.client()
        need(field(*client.request("GET", "/api/auth/mode"), "kind") == "local-account", "account_mode_missing")
        status, _ = client.request("POST", "/api/login",
                                   json.dumps({"username": username, "password": password}).encode())
        need(status == 200, "login_failed_" + str(status))
        status, raw = client.request("GET", "/api/state")
        need(status == 200, "state_failed_" + str(status))
        return client, json.loads(raw)

    def storage_files(self):
        """Number of regular files below the file directory, as the host sees it."""
        if self.args.engine_storage:
            return int(self.shell("find /storage -type f | wc -l", storage=self.storage).strip())
        return sum(len(files) for _, _, files in os.walk(self.storage))

    def down(self, volumes=True, keep_storage=False):
        """Remove the project; the file directory goes too unless it must survive for the next start."""
        self.compose("down", "--remove-orphans", *(["--volumes"] if volumes else []), check=False, timeout=120)
        if not keep_storage:
            self.remove_storage()
        self.ca = None

    def remove_storage(self):
        if self.args.engine_storage and self.storage:
            self.shell("rm -rf /parent/" + os.path.basename(self.storage), engine_parent=True)
        if self.work:
            self.work.cleanup()
            self.work = None


class Library:
    """The enrolled folder library as the web app drives it: one session stamp, exact JSON requests."""

    def __init__(self, client, state):
        self.client = client
        self.stamp = {"X-Happy-Session": state["sessionStamp"]}

    def call(self, method, path, body=None, headers=None):
        extra = dict(self.stamp)
        extra.update(headers or {})
        return self.client.request(method, path, body, extra, timeout=60)

    def listing(self, parent="root"):
        status, raw = self.call("GET", "/api/files/folders?parent=" + parent)
        need(status == 200, "folder_listing_" + str(status) + " " + raw.decode(errors="replace")[:120])
        return json.loads(raw)

    def upload(self, name, content):
        listing = self.listing()
        request = {"parent": "root", "name": name, "parentRevision": listing["current"]["revision"],
                   "version": listing["version"], "generation": listing["generation"]}
        encoded = base64.urlsafe_b64encode(json.dumps(request, separators=(",", ":")).encode()).rstrip(b"=").decode()
        status, raw = self.call("POST", "/api/files/folders/upload", content,
                                {"Content-Type": "application/octet-stream", "X-Happy-Folder-Upload": encoded})
        need(status == 201, "folder_upload_" + str(status) + " " + raw.decode(errors="replace")[:160])
        return json.loads(raw)

    def item(self, name):
        status, raw = self.call("GET", "/api/files/folders/items?parent=root")
        need(status == 200, "folder_items_" + str(status) + " " + raw.decode(errors="replace")[:120])
        payload = json.loads(raw)
        items = payload["items"] if isinstance(payload, dict) else payload
        return next((item for item in items if item.get("name") == name and not item.get("trashed")), None)

    def download(self, item):
        status, raw = self.call("POST", "/api/files/folders/download", json.dumps(
            {"parent": "root", "fileId": item["id"], "revision": item["revision"], "sha256": item["sha256"]},
            separators=(",", ":")).encode(), {"Content-Type": "application/json"})
        need(status == 200 and raw, "folder_download_" + str(status))
        return raw


def library_roundtrip(deploy, client, state, name):
    """Upload through the enrolled library, read it back and find its bytes on the host directory."""
    library = Library(client, state)
    listing = library.listing()
    need(listing["current"]["id"] == "root" and listing["current"]["parent"] == "", "folder_library_root_missing")
    before = deploy.storage_files()
    content = ("Happy single-file first run acceptance\n" + secrets.token_hex(32) + "\n").encode()
    library.upload(name, content)
    item = library.item(name)
    digest = hashlib.sha256(content).hexdigest()
    need(item is not None and item["bytes"] == len(content) and item["sha256"] == digest, "uploaded_item_mismatch")
    need(library.download(item) == content, "downloaded_bytes_differ")
    need(deploy.storage_files() > before, "uploaded_file_not_on_host_directory")
    return content, digest


def first_run(deploy):
    """A fresh directory: the service comes up in setup mode and is claimed once."""
    deploy.create_storage()
    deploy.up()
    need(deploy.state("happy-init")[:2] == ["exited", "0"], "init_did_not_succeed")
    need(deploy.health("happy") == "healthy", "service_not_healthy_in_setup")
    before = deploy.state("happy")
    logs = deploy.logs("happy")
    code = setup_code(logs)
    need(code is not None, "setup_code_missing_from_log")
    need(logs.count("Happy first run setup code:") == 1, "setup_code_printed_more_than_once")
    client = deploy.client()
    need(client.poll("/health/ready", "status", "setup"), "readiness_not_setup " + client.last)
    need(field(*client.request("GET", "/api/auth/mode"), "kind") == "first-run", "mode_not_first_run")
    status, page = client.request("GET", "/")
    need(status == 200 and b"<html" in page, "setup_page_missing")
    scripts = re.findall(rb'<script[^>]+src="([^"]+)"', page)
    need(scripts and any(b"setup/claim" in client.request("GET", s.decode())[1] for s in scripts),
         "setup_page_has_no_claim_route")
    need(client.request("GET", "/api/state")[0] == 404, "management_open_during_setup")
    username, display, password = "first-run-owner", "First Run Owner", passphrase()
    # Without the code from this host's log nobody completes the setup, however well formed.
    weak = json.dumps({"ticket": code, "username": username, "displayName": display,
                       "password": "too short", "confirm": "too short"}).encode()
    for refused in (b'{"ticket":"","username":"x","displayName":"x","password":"x","confirm":"x"}',
                    claim_payload("A" * 32 if code != "A" * 32 else "B" * 32, username, display, password),
                    weak, b'{"ticket":"x"}'):
        status, raw = client.request("POST", "/api/setup/claim", refused)
        need(status in (400, 409) and b"enrolled" not in raw, "refused_claim_accepted_" + str(status))
        need(field(*client.request("GET", "/api/auth/mode"), "kind") == "first-run", "refusal_left_setup_mode")
    status, raw = client.request("POST", "/api/setup/claim", claim_payload(code, username, display, password))
    # The service log names the refusal with a stable code only; it holds no secret.
    refusals = [line.split("setup refused ", 1)[1] for line in deploy.logs("happy").splitlines() if "setup refused " in line]
    need(status == 200 and raw.strip() == b'{"status":"enrolled"}',
         "claim_" + str(status) + " " + raw.decode(errors="replace")[:80] + " " + " ".join(refusals[-3:]))
    # The process leaves setup mode by itself; the restart policy brings it back.
    need(client.poll("/api/auth/mode", "kind", "local-account"), "service_did_not_restart_into_normal_mode " + client.last)
    after = deploy.state("happy")
    need(after[0] == "running" and int(after[2]) == int(before[2]) + 1, "service_did_not_restart_itself")
    need(client.poll("/health/ready", "status", "ready"), "readiness_not_ready_after_setup " + client.last)
    # Normal mode never routes the claim: anonymous callers are refused before routing.
    need(client.request("POST", "/api/setup/claim", b"{}")[0] in (401, 404), "claim_route_open_after_setup")
    need(deploy.wait_healthy("happy"), "service_not_healthy_after_setup")
    origin = "https://localhost:" + deploy.port
    need(deploy.docker("exec", deploy.container("happy"), "/usr/local/bin/happy", "owner-enrollment-status",
                       "--listen", "127.0.0.1:" + deploy.port, "--management-origin", origin,
                       "--management-ca", STATE + "/management-ca.pem").strip()
         == b"owner_enrolled_login_not_checked", "enrollment_status_not_enrolled")
    need(STATE + "/first-run-ticket" not in deploy.private_files(), "setup_code_kept")
    need(deploy.list_storage() == [LIBRARY], "file_library_not_created_on_storage")
    need(deploy.storage_mode() == ["10001", "10001", "700"], "storage_not_owned_by_service")
    signed_in, state = deploy.login(username, password)
    need(signed_in.request("POST", "/api/setup/claim", b"{}")[0] == 404, "claim_route_open_after_setup")
    # The root browser capability is three public booleans; the enrolled folder library is proven below.
    capability = state.get("fileBrowser")
    need(isinstance(capability, dict) and capability.get("available") is True and capability.get("blocked") is False,
         "file_browser_unavailable " + json.dumps(capability, sort_keys=True))
    name = "first-run-acceptance.txt"
    content, digest = library_roundtrip(deploy, signed_in, state, name)
    stranger = deploy.client()
    stranger.request("GET", "/api/auth/mode")
    wrong = stranger.request("POST", "/api/login",
                             json.dumps({"username": username, "password": passphrase()}).encode())[0]
    need(wrong == 401, "wrong_password_result_" + str(wrong))
    return username, password, name, content, digest


def persists(deploy, username, password, name, content, digest):
    """A stop and a start keep the account, the library, its file and the absent setup code."""
    deploy.down(volumes=False, keep_storage=True)
    deploy.up()
    need(deploy.state("happy-init")[:2] == ["exited", "0"], "init_did_not_preserve")
    client = deploy.client()
    need(client.poll("/health/ready", "status", "ready"), "readiness_not_ready_after_restart " + client.last)
    signed_in, state = deploy.login(username, password)
    library = Library(signed_in, state)
    item = library.item(name)
    need(item is not None and item["sha256"] == digest, "uploaded_file_lost_after_restart")
    need(library.download(item) == content, "downloaded_bytes_differ_after_restart")
    need(setup_code(deploy.logs("happy")) is None, "setup_code_reappeared_after_setup")
    need(deploy.storage_mode() == ["10001", "10001", "700"], "storage_ownership_changed_by_restart")


def remove_storage(deploy):
    if deploy.args.engine_storage:
        deploy.shell("rmdir /parent/" + os.path.basename(deploy.storage), engine_parent=True)
    else:
        os.rmdir(deploy.storage)


def refuses(deploy, name, prepare, code):
    """The init step (or the mount itself) must refuse a directory that is not a dedicated empty one."""
    deploy.project = deploy.base + "-" + name
    deploy.create_storage()
    prepare(deploy)
    result = deploy.compose("up", "--detach", "--wait", "--wait-timeout", "120", check=False)
    # Compose reports mount failures itself; the init step reports content refusals in its log.
    evidence = result.stderr.decode(errors="replace") + deploy.compose(
        "logs", "--no-log-prefix", "happy-init", check=False).stdout.decode(errors="replace")
    need(result.returncode != 0 and code in evidence, "wrong_storage_accepted_" + name)
    running = deploy.compose("ps", "--all", "--quiet", "happy", check=False).stdout.decode().split()
    need(all(deploy.docker("inspect", "--format", "{{.State.Status}}", cid).strip() != b"running" for cid in running),
         "service_started_on_wrong_storage_" + name)
    deploy.down()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--image", default="docker.io/fooololo/happy:v0.1.4")
    parser.add_argument("--port", type=int, default=16666)
    parser.add_argument("--subnet", default="172.30.92.0/24")
    parser.add_argument("--pull-policy", default="missing", help="use never for a locally built image")
    parser.add_argument("--engine-storage", action="store_true",
                        help="create the file directories on the Docker engine's data filesystem inside its VM "
                             "(OrbStack, Docker Desktop); default parent %s" % ENGINE_STORAGE_PARENT)
    parser.add_argument("--engine-storage-parent", default=ENGINE_STORAGE_PARENT,
                        help="parent directory for --engine-storage on the engine host")
    parser.add_argument("--project")
    parser.add_argument("--keep", action="store_true",
                        help="stop after the persistence check and leave that project running")
    args = parser.parse_args()
    deploy = Deployment(args)
    started = time.monotonic()
    passed = False
    try:
        username, password, name, content, digest = first_run(deploy)
        print("first_run: setup claimed, service restarted into normal mode, owner signed in, "
              "file uploaded, read back and found on the host directory")
        persists(deploy, username, password, name, content, digest)
        print("persistence: account, file library and the uploaded file survive down and up")
        if not args.keep:
            deploy.down()
            refuses(deploy, "notempty", lambda d: d.shell("touch /storage/notes.txt", storage=d.storage, readonly=False),
                    "container_init_storage_not_empty")
            refuses(deploy, "appfiles", lambda d: d.shell("touch /storage/state.json", storage=d.storage, readonly=False),
                    "container_init_storage_foreign")
            refuses(deploy, "missing", remove_storage, "bind source path does not exist")
            print("refusals: unrelated, application and missing directories are rejected before start")
        passed = True
        print("compose_first_run_verified %.0fs %s" % (time.monotonic() - started, args.image))
        return 0
    except Failure as failure:
        print("compose_first_run_failed " + str(failure), file=sys.stderr)
        return 1
    finally:
        if not passed or not args.keep:
            deploy.down()
        shutil.rmtree(deploy.files, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
