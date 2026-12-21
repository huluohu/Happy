#!/usr/bin/env python3
"""Complete the Docker Hub part of the separately published initial release."""
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
from urllib import error, request

ROOT = Path(__file__).resolve().parent
HUB = runpy.run_path(str(ROOT/"docker-hub.py"))
SOURCE = runpy.run_path(str(ROOT/"select-docker-release-source.py"))
VERSION = "v0.1.3"
REVISION = "479caea8b14fc81d9cd80da6b883cd15f5648c7f"
TARGET = "fooololo/happy"
NATIVE_RUN = 50728743425
require = SOURCE["require"]
field = SOURCE["field"]


def plan(event, env):
    sha = env.get("GITHUB_SHA", "")
    branch = "refs/heads/main"
    repository = field(event, "repository")
    require(env.get("GITHUB_EVENT_NAME") == "push" and env.get("GITHUB_REF") == branch
            and env.get("GITHUB_REPOSITORY") == "huluohu/Happy"
            and SOURCE["OBJECT_ID"].fullmatch(sha) and sha != "0"*40
            and field(event, "ref") == branch and field(event, "after") == sha
            and all(field(event, k) is False for k in ("created", "deleted", "forced"))
            and field(repository, "id") == SOURCE["REPO_ID"]
            and field(repository, "full_name") == "huluohu/Happy" and field(repository, "default_branch") == "main",
            "Docker follow-up requires an ordinary push to the canonical main branch")
    require(env.get("HAPPY_RELEASE_ENABLED") == "true", "Happy release is disabled")
    require(env.get("HUB_REPOSITORY") == TARGET, "Wrong Docker Hub destination")
    require(env.get("NATIVE_RUN") == str(NATIVE_RUN), "Wrong original native build run")
    for name in ("OCI_ARTIFACT_ID", "GITHUB_RUN_ID"):
        raw = env.get(name, "")
        require(raw.isascii() and raw.isdecimal() and 0 < len(raw) <= 16
                and not raw.startswith("0") and SOURCE["safe_id"](int(raw)), "Invalid current Actions artifact reference")
    require(HUB["DIGEST"].fullmatch(env.get("INDEX_DIGEST", "")), "Prepared OCI digest required")
    products = HUB["native_product_pin_map"](env.get("NATIVE_PRODUCT_PINS"), required=True)
    return dict(image=f"docker.io/{TARGET}:{VERSION}", revision=REVISION, products=products)


def api(path):
    return json.loads(subprocess.check_output(["gh", "api", path], timeout=30))


class HubNoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def hub_repository_absent(username, token):
    # The registry CLI can fail to list tags without exposing NAME_UNKNOWN.
    # Ask Docker Hub itself as the namespace owner, using its documented
    # token exchange and exact repository existence endpoint.
    hub = "https://hub.docker.com"
    client = request.build_opener(HubNoRedirect())
    login = request.Request(
        hub + "/v2/auth/token", method="POST",
        data=json.dumps({"identifier": username, "secret": token}).encode(),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with client.open(login, timeout=15) as reply:
            bearer = json.loads(reply.read(65537)).get("access_token")
        if not isinstance(bearer, str) or not 0 < len(bearer) <= 16384 or not all(
            c.isascii() and (c.isalnum() or c in "-_.") for c in bearer
        ):
            return False
        endpoint = hub + "/v2/namespaces/fooololo/repositories/happy"
        probe = request.Request(endpoint, method="HEAD", headers={"Authorization": "Bearer " + bearer})
        try:
            with client.open(probe, timeout=15):
                return False
        except error.HTTPError as exc:
            with exc:
                return exc.code == 404
    except (OSError, ValueError, AttributeError, TypeError):
        return False


def first_push_transport(env, probe=hub_repository_absent):
    def run(*args, **kwargs):
        try:
            return HUB["skopeo"](*args, **kwargs)
        except ValueError as exc:
            if (type(exc) is ValueError
                    and str(exc) == "skopeo list-tags failed; check repository access and registry state"
                    and args[0] == "list-tags" and args[-1] == "docker://docker.io/" + TARGET
                    and env.get("DOCKERHUB_USERNAME") == TARGET.split("/")[0]
                    and env.get("DOCKERHUB_TOKEN")
                    and probe(env["DOCKERHUB_USERNAME"], env["DOCKERHUB_TOKEN"])):
                print("Docker Hub confirmed the target repository does not exist; attempting first push.", flush=True)
                raise HUB["RegistryRepositoryNotFound"]("Docker Hub repository is not yet present") from None
            raise
    return run


def main():
    env = dict(os.environ)
    for secret in ("DOCKERHUB_TOKEN", "DOCKERHUB_USERNAME"):
        os.environ.pop(secret, None)
    event = json.loads(Path(env["GITHUB_EVENT_PATH"]).read_text())
    planned = plan(event, env)
    SOURCE["select"](NATIVE_RUN, REVISION, VERSION, api)
    artifact = api(SOURCE["REPO"] + "/actions/artifacts/" + env["OCI_ARTIFACT_ID"])
    origin = field(artifact, "workflow_run")
    require(field(artifact, "id") == int(env["OCI_ARTIFACT_ID"])
            and field(artifact, "expired") is False
            and field(artifact, "name") == f"happy-docker-followup-{env['GITHUB_SHA']}-{env['GITHUB_RUN_ATTEMPT']}"
            and field(origin, "id") == int(env["GITHUB_RUN_ID"])
            and field(origin, "head_sha") == env["GITHUB_SHA"]
            and field(origin, "head_branch") == "main"
            and field(origin, "head_repository_id") == SOURCE["REPO_ID"]
            and field(origin, "repository_id") == SOURCE["REPO_ID"],
            "OCI transfer is not from this exact run and attempt")
    program_env = env | {"VERSION": VERSION, "GITHUB_SHA": REVISION}
    path = Path(env["RUNNER_TEMP"])/"happy.oci.tar"
    if sys.argv[1:] == ["publish"]:
        _, digest = HUB["publish_verified_plan"](path, program_env, planned["image"],
                                                  run=first_push_transport(program_env),
                                                  expected_products=planned["products"])
        with open(env["GITHUB_OUTPUT"], "a", encoding="ascii") as output:
            print("digest="+digest, file=output)
    else:
        require(sys.argv[1:] == ["verify"], "Expected verify or publish")
        HUB["verify"](path, program_env, expected_products=planned["products"])


if __name__ == "__main__":
    try:
        main()
    except ValueError as exc:
        sys.exit(str(exc))
    except (KeyError, OSError, TypeError, subprocess.SubprocessError):
        sys.exit("Unable to verify the Docker follow-up inputs")
