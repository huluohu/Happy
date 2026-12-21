"""Verify Docker continuation selects only artifacts from the successful exact native build."""
from copy import deepcopy
import hashlib
import stat
import tempfile
from zipfile import ZipFile, ZipInfo
from pathlib import Path
import runpy
import unittest

MOD = Path(__file__).with_name("select-docker-release-source.py")
COMMIT = "a" * 40
R = "repos/huluohu/Happy"
TAG = "v0.1.3"
RUN = 104
ATT = 2
RID = 1443073202


class Origin(unittest.TestCase):
    def setUp(self):
        self.module = runpy.run_path(str(MOD))
        self.select = self.module["select"]
        self.run_path = f"{R}/actions/runs/{RUN}"
        self.artifact_path = self.run_path + "/artifacts?per_page=100"
        self.jobs_path = f"{self.run_path}/attempts/{ATT}/jobs?per_page=100"
        self.tag_path = f"{R}/git/ref/tags/{TAG}"
        self.payload = {
            self.run_path: dict(id=RUN, run_attempt=ATT, event="workflow_dispatch", status="completed",
                                conclusion="success", head_sha=COMMIT, head_branch=TAG,
                                path=".github/workflows/release.yml@refs/tags/" + TAG,
                                actor={"login":"github-actions[bot]"},
                                repository={"id":RID}, head_repository={"id":RID}),
            self.jobs_path: dict(total_count=2, jobs=[
                dict(id=88, run_id=RUN, name="plan", status="completed", conclusion="success"),
                dict(id=89, run_id=RUN, name="native / candidate", status="completed", conclusion="success",
                     steps=[dict(name=name, conclusion="success") for name in (
                         "Run sh scripts/check.sh --hosted-core-complete",
                         "Build unsigned review artifacts",
                         "Seal the original native programs for Docker")]),
            ]),
            self.tag_path: dict(ref="refs/tags/"+TAG, object=dict(type="commit", sha=COMMIT)),
            self.artifact_path: dict(total_count=2, artifacts=[self.asset("happy-candidate", 91),
                                                            self.asset("happy-docker-native", 92)]),
        }

    def asset(self, prefix, aid):
        return dict(id=aid, name=f"{prefix}-{COMMIT}-{RUN}-{ATT}", expired=False,
                    digest="sha256:" + str(aid)[-1] * 64,
                    workflow_run=dict(id=RUN, repository_id=RID, head_repository_id=RID,
                                      head_branch=TAG, head_sha=COMMIT))

    def choose(self):
        return self.select(RUN, COMMIT, TAG, lambda path: self.payload[path])

    def test_docker_does_not_wait_for_openwrt_or_github_release(self):
        self.payload[self.run_path]["conclusion"] = "failure"
        self.assertEqual(self.choose()["desktop_id"], 91)

    def test_successful_complete_native_job_and_required_steps_are_mandatory(self):
        jobs = self.payload[self.jobs_path]["jobs"]
        candidate = jobs[1]
        candidate["conclusion"] = "failure"
        with self.assertRaises(ValueError):
            self.choose()
        candidate["conclusion"] = "success"
        candidate["steps"][-1]["conclusion"] = "skipped"
        with self.assertRaises(ValueError):
            self.choose()
        candidate["steps"][-1]["conclusion"] = "success"
        candidate["run_id"] = RUN + 1
        with self.assertRaises(ValueError):
            self.choose()
        candidate["run_id"] = RUN
        jobs[0]["conclusion"] = "failure"
        with self.assertRaises(ValueError):
            self.choose()

    def test_only_exact_formal_artifacts_selected(self):
        self.assertEqual(self.choose(), dict(desktop_id=91, evidence_id=92,
                         desktop_digest="sha256:" + "1"*64, evidence_digest="sha256:" + "2"*64))

    def test_untrusted_or_nonterminal_runs_and_tag_changes_rejected(self):
        for path, key, values in [
            (self.run_path, "event", ("push", "pull_request")),
            (self.run_path, "actor", ({"login":"someone"},)),
            (self.run_path, "path", (".github/workflows/release-preview.yml",)),
            (self.run_path, "conclusion", ("cancelled", "skipped")),
            (self.run_path, "head_sha", ("b"*40,)),
            (self.run_path, "head_repository", ({"id":3},)),
            (self.tag_path, "object", (dict(type="commit", sha="b"*40),)),
        ]:
            for v in values:
                with self.subTest(key=key, value=v):
                    old = self.payload[path][key]
                    self.payload[path][key] = v
                    with self.assertRaises(ValueError):
                        self.choose()
                    self.payload[path][key] = old

    def test_stale_duplicated_expired_or_unverified_transfer_rejected(self):
        original = deepcopy(self.payload[self.artifact_path])
        for fault in ("stale-name", "stale-run", "expired", "duplicate-name", "same-id", "bad-digest", "incomplete"):
            with self.subTest(fault=fault):
                items = deepcopy(original)
                first, second = items["artifacts"]
                if fault == "stale-name": first["name"] = first["name"][:-1] + "1"
                if fault == "stale-run": first["workflow_run"]["id"] -= 1
                if fault == "expired": second["expired"] = True
                if fault == "duplicate-name":
                    items["artifacts"].append(self.asset("happy-candidate", 93))
                    items["total_count"] += 1
                if fault == "same-id": second["id"] = first["id"]
                if fault == "bad-digest": second["digest"] = None
                if fault == "incomplete": items["total_count"] += 1
                self.payload[self.artifact_path] = items
                with self.assertRaises(ValueError):
                    self.choose()


class Archive(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.archive = self.root/"artifact.zip"
        self.stage = self.root/"staged"
        self.contents = {"amd64-product.json": b"one", "arm64-product.json": b"two",
                         "docker-native-inputs.json": b"three"}
        self.unpack = runpy.run_path(str(MOD))["unpack_artifact"]

    def write_archive(self, extra=None, mode=stat.S_IFREG | 0o600):
        with ZipFile(self.archive, "w") as archive:
            for name, data in self.contents.items():
                member = ZipInfo(name)
                member.create_system = 3
                member.external_attr = mode << 16
                archive.writestr(member, data)
            if extra is not None:
                archive.writestr(extra, b"wrong")
        return "sha256:" + hashlib.sha256(self.archive.read_bytes()).hexdigest()

    def test_only_exact_digest_and_bounded_expected_files_materialize(self):
        digest = self.write_archive()
        self.unpack(self.archive, digest, self.stage, "evidence")
        self.assertEqual({p.name: p.read_bytes() for p in self.stage.iterdir()}, self.contents)
        self.assertEqual(self.stage.stat().st_mode & 0o777, 0o700)

    def test_pair_downloads_exact_ids_and_only_hands_off_complete_inventory(self):
        stage = runpy.run_path(str(MOD))["stage_artifacts"]
        desktop = {f"happy-v0.1.3-{system}-{arch}.tar.gz": b"exact"
                   for system in ("linux", "darwin") for arch in ("amd64", "arm64")}
        desktop.update({f"happy-native-v0.1.3-linux-{arch}.tar.gz": b"exact"
                        for arch in ("amd64", "arm64")})
        desktop.update({"desktop.json": b"{}", "SHA256SUMS": b"pins"})
        evidence, self.contents = self.contents, desktop
        pins = {"desktop_id": 91, "desktop_digest": self.write_archive(), "evidence_id": 92}
        data = {91: self.archive.read_bytes()}
        self.contents = evidence
        pins["evidence_digest"] = self.write_archive()
        data[92] = self.archive.read_bytes()
        observed = []

        def download(asset, output):
            observed.append(asset)
            output.write(data[asset])

        changed = dict(pins, evidence_digest="sha256:" + "0"*64)
        with self.assertRaises(ValueError):
            stage(changed, self.stage, download)
        self.assertFalse(self.stage.exists())
        observed.clear()
        pin = stage(pins, self.stage, download)
        self.assertEqual(observed, [91,92])
        self.assertEqual(pin, hashlib.sha256(evidence["docker-native-inputs.json"]).hexdigest())
        self.assertEqual(set(p.name for p in self.stage.iterdir()), {"desktop", "evidence"})
        self.assertEqual({p.name: p.read_bytes() for p in (self.stage/"desktop").iterdir()}, desktop)
        self.assertEqual({p.name: p.read_bytes() for p in (self.stage/"evidence").iterdir()}, evidence)

    def test_mismatch_links_traversal_or_extra_cannot_leave_outputs(self):
        import warnings
        variants = [(None, stat.S_IFREG | 0o600, "sha256:"+"0"*64),
                    ("../escape", stat.S_IFREG | 0o600, None),
                    ("amd64-product.json", stat.S_IFREG | 0o600, None),
                    (None, stat.S_IFLNK | 0o777, None),
                    ("extra", stat.S_IFREG | 0o600, None)]
        for extra, mode, override in variants:
            with self.subTest(extra=extra, mode=mode, override=override), warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                digest = self.write_archive(extra=extra, mode=mode)
                with self.assertRaises(ValueError):
                    self.unpack(self.archive, override or digest, self.stage, "evidence")
                self.assertFalse(self.stage.exists())
                self.assertFalse((self.root/"escape").exists())


if __name__ == "__main__":
    unittest.main()
