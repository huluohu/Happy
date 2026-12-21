#!/usr/bin/env python3
"""Find the exact native run's source archives for the Docker Hub follow-up."""
import argparse
import hashlib
import os
from pathlib import Path
import json
import re
import shutil
import stat
import subprocess
import tempfile
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile

REPO = "repos/huluohu/Happy"
REPO_ID = 1443073202
OBJECT_ID = re.compile(r"[0-9a-f]{40}")
ARTIFACT_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def require(ok, diagnostic):
    if not ok:
        raise ValueError(diagnostic)


def field(row, key):
    return row.get(key) if isinstance(row, dict) else None


def safe_id(value):
    return type(value) is int and 0 < value < 2 ** 53


def pinned_source(commit, tag):
    require(tag == "v0.1.3" and OBJECT_ID.fullmatch(commit) and commit != "0"*40,
            "Expected the pinned initial native release")


def trusted_run(row, commit, tag):
    path = ".github/workflows/release.yml"
    return (safe_id(field(row, "id")) and safe_id(field(row, "run_attempt"))
            and field(row, "event") == "workflow_dispatch"
            and field(row, "status") == "completed" and field(row, "conclusion") in ("success", "failure")
            and field(row, "head_sha") == commit and field(row, "head_branch") == tag
            and field(row, "path") in (path, path+"@refs/tags/"+tag)
            and field(field(row, "actor"), "login") == "github-actions[bot]"
            and all(field(field(row, k), "id") == REPO_ID for k in ("repository", "head_repository")))


def require_native_build(page, run_id):
    jobs = field(page, "jobs")
    require(isinstance(jobs, list) and type(field(page, "total_count")) is int
            and len(jobs) == page["total_count"] <= 100, "Incomplete formal build jobs")

    def successful_job(name):
        matches = [job for job in jobs if field(job, "name") == name]
        require(len(matches) == 1, "Missing or ambiguous formal build job: " + name)
        job, = matches
        require(safe_id(field(job, "id")) and field(job, "run_id") == run_id
                and field(job, "status") == "completed" and field(job, "conclusion") == "success",
                "Formal build job did not succeed: " + name)
        return job

    successful_job("plan")
    candidate = successful_job("native / candidate")
    steps = field(candidate, "steps")
    require(isinstance(steps, list) and 0 < len(steps) <= 100, "Incomplete native candidate steps")
    for name in ("Run sh scripts/check.sh --hosted-core-complete",
                 "Build unsigned review artifacts", "Seal the original native programs for Docker"):
        require([field(step, "conclusion") for step in steps if field(step, "name") == name] == ["success"],
                "Native candidate step did not succeed: " + name)


def select(run_id, commit, tag, api):
    pinned_source(commit, tag)
    require(safe_id(run_id), "Invalid formal Actions run")
    run_path = REPO + "/actions/runs/" + str(run_id)
    row = api(run_path)
    require(field(row, "id") == run_id and trusted_run(row, commit, tag),
            "Wrong or unfinished automated release for this source")
    ref = "refs/tags/" + tag
    attempt = row["run_attempt"]
    require_native_build(api(run_path + f"/attempts/{attempt}/jobs?per_page=100"), run_id)
    row = api(REPO + "/git/ref/tags/" + tag)
    require(field(row, "ref") == ref and field(field(row, "object"), "type") == "commit"
            and field(field(row, "object"), "sha") == commit, "Native release tag moved")
    page = api(run_path + "/artifacts?per_page=100")
    rows = field(page, "artifacts")
    require(isinstance(rows, list) and type(field(page, "total_count")) is int
            and len(rows) == page["total_count"] <= 100, "Incomplete native artifact roster")
    suffix = f"-{commit}-{run_id}-{attempt}"
    found = {}
    for role, prefix in (("desktop", "happy-candidate"), ("evidence", "happy-docker-native")):
        hits = [r for r in rows if field(r, "name") == prefix + suffix]
        require(len(hits) == 1, "Missing or ambiguous " + role + " artifact")
        artifact, = hits
        origin = field(artifact, "workflow_run")
        digest = field(artifact, "digest")
        require(safe_id(field(artifact, "id")) and field(artifact, "expired") is False
                and isinstance(digest, str) and ARTIFACT_DIGEST.fullmatch(digest)
                and (field(origin, "id"), field(origin, "repository_id"), field(origin, "head_repository_id"),
                     field(origin, "head_branch"), field(origin, "head_sha")) ==
                    (run_id, REPO_ID, REPO_ID, tag, commit), "Different or unverified " + role + " artifact")
        found[role + "_id"] = artifact["id"]
        found[role + "_digest"] = digest
    require(found["desktop_id"] != found["evidence_id"], "Native artifact IDs collide")
    return found


def unpack_artifact(path, digest, destination, role):
    allowed = {
        "evidence": {arch+"-product.json": 64 << 10 for arch in ("amd64", "arm64")}
                    | {"docker-native-inputs.json": 64 << 10},
        "desktop": {f"happy-v0.1.3-{system}-{arch}.tar.gz": 256 << 20
                    for system in ("linux", "darwin") for arch in ("amd64", "arm64")}
                   | {f"happy-native-v0.1.3-linux-{arch}.tar.gz": 256 << 20
                      for arch in ("amd64", "arm64")}
                   | {"SHA256SUMS": 64 << 10, "desktop.json": 64 << 10},
    }
    require(role in allowed and ARTIFACT_DIGEST.fullmatch(digest), "Invalid archive plan")
    expected = allowed[role]
    path, destination = Path(path), Path(destination)
    require(not os.path.lexists(destination), "Native archive destination already exists")
    parent = destination.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid() and not parent.st_mode & 0o022,
            "Native archive staging parent is not private to this account")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
        initial = os.fstat(src.fileno())
        require(stat.S_ISREG(initial.st_mode) and initial.st_nlink == 1 and initial.st_uid == os.geteuid()
                and not initial.st_mode & 0o022 and 0 < initial.st_size <= (sum(expected.values()) + (1 << 20)),
                "Unexpected native artifact transfer stream")
        require("sha256:" + hashlib.file_digest(src, "sha256").hexdigest() == digest,
                "GitHub artifact archive digest changed")
        src.seek(0)
        with tempfile.TemporaryDirectory(prefix=".native-transfer-", dir=destination.parent) as root:
            staged = Path(root)/"complete"
            staged.mkdir(mode=0o700)
            try:
                with ZipFile(src) as z:
                    rows = z.infolist()
                    require(len(rows) == len(expected) and {i.filename for i in rows} == set(expected),
                            "Different native artifact member roster")
                    for entry in rows:
                        kind = stat.S_IFMT(entry.external_attr >> 16)
                        require(entry.orig_filename == entry.filename and kind in (0, stat.S_IFREG)
                                and entry.compress_type in (ZIP_STORED, ZIP_DEFLATED)
                                and not entry.flag_bits & 1 and not entry.is_dir()
                                and 0 < entry.file_size <= expected[entry.filename],
                                "Unsafe native artifact member")
                        with z.open(entry) as source, (staged/entry.filename).open("xb") as output:
                            shutil.copyfileobj(source, output, 1 << 20)
                        require((staged/entry.filename).stat().st_size == entry.file_size,
                                "Incomplete native artifact member")
            except (BadZipFile, RuntimeError, NotImplementedError) as exc:
                raise ValueError("Invalid native artifact archive") from exc
            final = os.fstat(src.fileno())
            require((final.st_size, final.st_mtime_ns, final.st_ctime_ns) ==
                    (initial.st_size, initial.st_mtime_ns, initial.st_ctime_ns),
                    "Native archive changed during verification")
            staged.rename(destination)


def stage_artifacts(selection, destination, download):
    destination = Path(destination)
    require(destination.is_absolute() and destination.parent.resolve(strict=True) == destination.parent
            and not os.path.lexists(destination), "Expected an absent absolute native staging destination")
    for role in ("desktop", "evidence"):
        require(safe_id(selection[role + "_id"]) and ARTIFACT_DIGEST.fullmatch(selection[role + "_digest"]),
                "Invalid native artifact transfer")
    require(selection["desktop_id"] != selection["evidence_id"], "Native artifact IDs collide")
    with tempfile.TemporaryDirectory(prefix=".native-cohort-", dir=destination.parent) as temporary:
        temp = Path(temporary)
        ready = temp/"cohort"
        ready.mkdir(mode=0o700)
        for role in ("desktop", "evidence"):
            path = temp/(role+".zip")
            with path.open("xb") as out:
                download(selection[role + "_id"], out)
            unpack_artifact(path, selection[role + "_digest"], ready/role, role)
            path.unlink()
        seal = hashlib.sha256((ready/"evidence"/"docker-native-inputs.json").read_bytes()).hexdigest()
        ready.rename(destination)
        return seal


def main():
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    cli.add_argument("--run", type=int, required=True)
    cli.add_argument("--commit", required=True)
    cli.add_argument("--tag", required=True)
    cli.add_argument("--stage", type=Path)
    args = cli.parse_args()

    def api(path):
        return json.loads(subprocess.check_output(["gh", "api", path], timeout=30))

    try:
        selected = select(args.run, args.commit, args.tag, api)
        if args.stage is not None:
            def download(artifact_id, out):
                subprocess.run(["gh", "api", f"{REPO}/actions/artifacts/{artifact_id}/zip"],
                               stdout=out, check=True, timeout=300)

            selected["native_seal"] = stage_artifacts(selected, args.stage, download)
        print(json.dumps(selected, sort_keys=True))
    except (ValueError, OSError, subprocess.SubprocessError):
        cli.exit(1, "Unable to verify the successful native build and original artifact IDs\n")


if __name__ == "__main__":
    main()
