"""Owned cold pair prerequisite checks; no Docker or host root writes."""
import base64
import io
import json
import os
import subprocess
from types import SimpleNamespace
from contextlib import contextmanager, redirect_stdout
from getpass import GetPassWarning
from pathlib import Path
import runpy
import struct
import tempfile
import unittest
import warnings
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
RESTORE = runpy.run_path(str(ROOT / "docker" / "paired-restore-hub.py"))
PAIR = RESTORE["PAIR"]
ARCHIVE = runpy.run_path(str(ROOT / "scripts" / "test-cold-storage-pair.py"))["archive"]
ID = "sha256:" + "a" * 64
SOURCE = "docker.io/example/happy@" + ID
NEW_PROJECT = "isolated-restore"


def wire(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + "\n").encode()


def save(path, data):
    path.write_bytes(data)
    path.chmod(0o600)


class HubPairedRestore(unittest.TestCase):
    def test_running_mounted_registration_uses_actual_v9_flag_and_exact_bytes(self):
        verify = RESTORE["require_running_mounted_registration"]
        probe = RESTORE["ST"]["running_storage_registration"]
        cid = "e"*64
        binding = {"store": "fs-"+"1"*32, "owner": "2"*64, "epoch": "3"*64,
                   "largeMediaProfile": PAIR.MOUNTED_MEDIA, "mediaRoot": PAIR.MEDIA}

        def canonical(values):
            return json.dumps(values, separators=(",", ":")).encode("ascii")

        v9 = canonical(binding)
        legacy = canonical({key: value for key, value in binding.items() if key != "largeMediaProfile"})
        other_v9 = canonical({**binding, "owner": "4"*64})
        unsupported = canonical({**binding, "largeMediaProfile": "mounted-media-v2"})

        for raw, pin, version, expected in (
                (v9, RESTORE["sha"](v9), True, True),
                (legacy, RESTORE["sha"](legacy), False, False),
                (other_v9, RESTORE["sha"](v9), True, False),
                (unsupported, RESTORE["sha"](unsupported), None, False)):
            with self.subTest(version=version, expected=expected):
                def call(*cmd, **bounds):
                    self.assertEqual(cmd[:5], ("container", "exec", cid, "/bin/sh", "-c"))
                    self.assertEqual(cmd[-1], PAIR.STATE + "/" + PAIR.APP_REGISTRATION)
                    self.assertEqual(bounds, {"timeout": 5, "output_limit": 4096})
                    return raw

                if version is not None:
                    self.assertEqual(probe(call, cid), (version, bytes.fromhex(RESTORE["sha"](raw))))
                if expected:
                    verify(call, cid, pin)
                else:
                    with self.assertRaises(ValueError):
                        verify(call, cid, pin)

    def test_mounted_import_completion_requires_linked_final_receipt_and_current_roots(self):
        method = RESTORE["read_mounted_import_completion"]
        digest = RESTORE["sha"]
        encode = RESTORE["ST"]["record_bytes"]
        private = Path("/owned-no-io")
        names = {role: role for role in ("prepare", "created", "imported", "completed")}
        archive = "4"*64
        prepared = {"mediaArchiveSHA256": archive}
        p = digest(encode(prepared))
        created = {"prepare": p, "container": "a"*64, "backing": [[11, 13], [12, 14]]}
        c = digest(encode(created))
        imported = {"prepare": p, "created": c, "container": created["container"],
                    "backing": created["backing"], "archive": archive, "serviceStartAuthorized": False}
        i = digest(encode(imported))
        completed = {"version": 1, "phase": "mounted_import_readback_complete_no_start",
                     "prepare": p, "created": c, "imported": i,
                     "container": created["container"], "serviceStartAuthorized": False}
        pin = digest(encode(completed))
        exact = {role: encode(record) for role, record in zip(names, (prepared, created, imported, completed))}
        for fault in ("none", "provisional-only", "drifting-import", "target-changed", "wrong-pin"):
            with self.subTest(fault=fault):
                observed = dict(exact)
                checks = []
                if fault == "provisional-only":
                    del observed["completed"]

                def checkpoint():
                    checks.append(True)
                    if fault == "target-changed" and len(checks) == 2:
                        raise ValueError("original selected stopped target changed")
                    if fault == "drifting-import" and len(checks) == 2:
                        observed["imported"] += b" "

                def read(path, maximum):
                    self.assertEqual(path.parent, private)
                    if path.name not in observed:
                        raise FileNotFoundError(path.name)
                    self.assertLessEqual(len(observed[path.name]), maximum)
                    return observed[path.name]

                with patch.object(PAIR, "small_file", side_effect=read):
                    args = (private, names, "5"*64 if fault == "wrong-pin" else pin,
                            prepared, created, imported, checkpoint)
                    if fault == "none":
                        self.assertEqual(method(*args), completed)
                        self.assertEqual(len(checks), 3)
                    else:
                        with self.assertRaises((ValueError, FileNotFoundError)):
                            method(*args)
                        if fault == "wrong-pin":
                            self.assertFalse(checks)

    def test_mounted_import_only_provisional_readback_and_no_replay(self):
        for fault in ("none", "bytes", "created", "final", "prior", "sync", "stale-volume"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                private, source, pair, new_app, new_media = [root / name for name in (
                    "private", "exact-source", "pair", "app", "media")]
                for path in (private, source, pair, new_app, new_media):
                    path.mkdir(mode=0o700)
                intent = source / "intent.json"
                original = b"immutable original receipt"
                save(intent, original)
                manifest = b"approved archived manifest"
                save(pair/"manifest.json", manifest)
                state = b'{"projection":"synthetic prospective owner"}'
                native_sha = "1"*64
                registration = b'{"fixture":"v9 registration"}'
                known = "f-"+"2"*32
                blob = "b-"+"3"*32
                payload = b"owned original V9 archive bytes"
                index = b"approved canonical V9 catalogue bytes"
                archive_sha = ARCHIVE(pair/"media.tgz", [(".", None), ("./private-files-v1", None),
                    ("./private-files-v1/index.json", index), ("./private-files-v1/"+blob, payload)])
                evidence = dict(registrationSHA256=RESTORE["sha"](registration),
                    catalogSHA256=RESTORE["sha"](index), manifestBytes=manifest, mediaArchiveSHA256=archive_sha,
                    records=[dict(blobId=blob, item=dict(id=known, sha256=RESTORE["sha"](payload), trashed=False))])
                fresh = {"management-tls.json": b"fresh tls", "management-ca.pem": b"fresh ca",
                         "password-policy.json": b"fresh policy"}
                for key, body in fresh.items():
                    save(private/key, body)
                names = {role: ".owned-v9-" + role for role in ("prepare", "created", "imported", "completed")}
                tokens = [("tmp", "net", ((11, 13), (12, 14)))]
                cid = "9"*64
                selected = []
                effects = []
                guarded = []
                synced = []
                precreate = []
                readbacks = []

                def prevents_replay():
                    if any((private/name).exists() for name in names.values()):
                        raise ValueError("test restore already attempted")
                if fault == "prior":
                    save(private/names["prepare"], b"independent original transaction")
                args = SimpleNamespace(image=SOURCE, version="v0.0.1", mounted_catalog_verifier="/trusted/original-happy",
                    mounted_catalog_verifier_sha256=native_sha, native_verifier=Path("/trusted/target-happy"),
                    native_verifier_sha256="4"*64, commit="5"*40, arch="amd64", project=NEW_PROJECT, port=18042,
                    storage_dir=str(new_media), file_id=known, file_sha256=RESTORE["sha"](payload))
                before = dict(manifestSHA256=RESTORE["sha"](manifest),
                              app={"Source": str(root/"original-app")}, media={"Source": str(root/"original-files")})
                app, media = {"Source": str(new_app)}, {"Source": str(new_media)}

                class Target:
                    engine, image, raw_model, docker, env = "owned-engine", ID, b"frozen model", ["owned-engine"], {}
                    def verify_target_base(self):
                        pass
                    def candidate_peers(self):
                        return []
                    def no_target_project(self):
                        self_test.assertFalse(selected)
                    def project_call(self, *op, **kw):
                        self_test.assertEqual(op, ("create", "--no-build", "--pull", "never", "--no-recreate", "happy"))
                        self_test.assertTrue((private/names["prepare"]).exists())
                        self_test.assertGreaterEqual(len(precreate), 2)
                        effects.append("create-no-start")
                        selected.append(cid)
                    def created_selection(self):
                        return cid
                    def inspect(self, exact, phase):
                        self_test.assertEqual((exact, phase), (cid, "created"))
                        if fault == "created" and guarded:
                            raise ValueError("created generation lost")
                        return {"Created": "exact never-started original generation"}, app, media
                    def backing(self, a, m):
                        self_test.assertEqual((a, m), (app, media))
                        return tokens[0]
                    def call(self, *op, **kw):
                        self_test.fail("mounted import must never dispatch service start, exec, or a Docker write")

                damaged = root/"damaged-media.tgz"
                ARCHIVE(damaged, [(".", None), ("./private-files-v1", None),
                    ("./private-files-v1/index.json", index),
                    ("./private-files-v1/"+blob, b"x"+payload[1:])])
                real_import = RESTORE["RestoreImport"]

                def identity_for_role(role):
                    return "11:13" if role == "application" else "12:14"

                class Transfer(real_import):
                    # Keep the real constrained argv, exact tar stream and
                    # digest/readback checks. Substitute only daemon transport.
                    def __init__(self, docker, env, image, arch, paths, checkpoint, *, preserve_destination=False):
                        self.observed = {}
                        self_test.assertEqual(paths, {"application": str(new_app), "storage": str(new_media)})
                        self_test.assertEqual((image, arch), (ID, "amd64"))
                        self_test.assertTrue(preserve_destination)
                        super().__init__(docker, env, image, arch, paths, checkpoint, spawn=self.send,
                                         preserve_destination=preserve_destination)
                    def role(self, argv, *, read_only):
                        self_test.assertEqual(argv[:4], ["owned-engine", "run", "--rm", "-i"])
                        self_test.assertEqual(argv[argv.index("--network")+1], "none")
                        self_test.assertEqual(argv[argv.index("--pull")+1], "never")
                        mount = argv[argv.index("--mount")+1]
                        role = "application" if "dst=/var/lib/happy," in mount or mount.endswith("dst=/var/lib/happy") else "storage"
                        self_test.assertEqual(mount.endswith(",readonly"), read_only)
                        self_test.assertIn("src="+self.mounts[role]+",dst=", mount)
                        return role
                    def send(self, argv, *, env, stdin, **kw):
                        self_test.assertTrue(guarded and (private/names["created"]).exists())
                        self_test.assertFalse((private/names["imported"]).exists())
                        role = self.role(argv, read_only=False)
                        self_test.assertEqual(argv[argv.index("--entrypoint")+1], "/usr/local/bin/happy")
                        self_test.assertEqual(argv[-5:], ["docker-mounted-import-receive", "--role", role,
                                                         "--root-identity", identity_for_role(role)])
                        length, = struct.unpack(">I", stdin.read(4))
                        header = json.loads(stdin.read(length))
                        archive = [(".", None)]
                        prefix = ""
                        if role == "storage":
                            prefix = "private-files-v1/"
                            archive.append(("./private-files-v1", None))
                        for leaf, size, digest in header:
                            self_test.assertFalse("/" in leaf or leaf in (".", ".."))
                            body = stdin.read(size)
                            self_test.assertEqual(RESTORE["sha"](body), digest)
                            archive.append(("./" + prefix + leaf, body))
                        self_test.assertEqual(stdin.read(), b"")
                        rebuilt = root/("daemon-observed-" + role + ".tgz")
                        ARCHIVE(rebuilt, archive)
                        body = rebuilt.read_bytes()
                        self.observed[role] = body
                        expected = RESTORE["transfer_inventory"](io.BytesIO(body), role)
                        if role == "storage":
                            self_test.assertEqual(expected["private-files-v1/"+blob][2], RESTORE["sha"](payload))
                        else:
                            self_test.assertEqual(expected["state.json"][2], RESTORE["sha"](state))
                            self_test.assertNotIn("state.json.lock", expected)
                        effects.append("transfer-"+role)
                    def capture(self, argv, env, output, limit, popen, timeout):
                        self_test.assertTrue(guarded)
                        role = self.role(argv, read_only=True)
                        readbacks.append(role)
                        if fault == "final" and len(readbacks) > 2:
                            raise ValueError("final readback interrupted")
                        body = damaged.read_bytes() if fault == "bytes" and role == "storage" else self.observed[role]
                        self_test.assertLessEqual(len(body), limit)
                        output.write(body)
                    def readback(self, role, scratch, identity, inventory):
                        return super().readback(role, scratch, identity, inventory, capture=self.capture)

                self_test = self
                def scope(_args, *, mounted_sha=None):
                    self.assertEqual(mounted_sha, native_sha)
                    prevents_replay()
                    return private, intent, original, before, pair, (12, 14), private.lstat(), names, fresh, Target()
                @contextmanager
                def hold(a, m, backing):
                    self.assertEqual((a, m, backing), (str(new_app), str(new_media), tokens[0][2]))
                    guarded.append(True)
                    self.assertFalse((new_app/"state.json.lock").exists())
                    try:
                        def check():
                            self.assertTrue(guarded)
                        def sync(app_expected, media_expected, fd):
                            check()
                            self.assertEqual(readbacks, ["application", "storage"])
                            self.assertFalse((private/names["imported"]).exists())
                            self.assertEqual(fd, "held-engine-parent")
                            if fault == "sync":
                                raise ValueError("sync failed")
                            synced.append(True)
                        yield check, sync
                    finally:
                        guarded.pop()
                @contextmanager
                def witness(target, before):
                    def absent():
                        if fault == "stale-volume":
                            raise ValueError("physically stale volume")
                        self.assertFalse(selected)
                        precreate.append(True)
                    def confirm(actual):
                        self.assertEqual(actual, str(new_app))
                        self.assertEqual(selected, [cid])
                    yield str(new_app), "held-engine-parent", absent, confirm
                @contextmanager
                def projector(*select):
                    self.assertEqual(select[1:], ("4"*64, "amd64", "5"*40))
                    def call(raw, *, mounted_import=False):
                        self.assertTrue(mounted_import)
                        self.assertEqual(raw, b"fixture typed native request")
                        return state
                    yield call
                def projection(staged, owner, password, tls, ca, policy, project):
                    self.assertEqual((owner, password), ("owner", "owned synthetic password"))
                    return project(b"fixture typed native request"), {
                        "file-folders-enrolled-v1.json": registration, "state.json.identity-required": b"marker",
                    }, {}
                module = RESTORE["apply_mounted_import"].__globals__
                old_content = (pair/"media.tgz").read_bytes()
                with patch.dict(module, restore_target_scope=scope, hold_mounted_import_roots=hold,
                                witnessed_mounted_volume_parent=witness, mount_source=lambda *a, **kw: ("owned", "/"),
                                read_mounted_source=lambda *a: evidence,
                                approved_mounted_catalog_verifier=lambda *a: object(),
                                RestoreImport=Transfer, require_disjoint_mounts=lambda *a, **kw: None,
                                local_projector=projector, request_projection=projection,
                                read_private_files=lambda *a: {"file-folders-enrolled-v1.json": registration}), \
                        patch.object(PAIR, "stage", return_value=root), patch.object(PAIR, "verify_staged"), \
                        patch.dict(RESTORE["ST"], host_identity=lambda _: (12, 14), recovery_peer_snapshot=lambda *a: []), \
                        patch.dict(RESTORE["HUB"], check_management_port=lambda _: None):
                    def run():
                        return RESTORE["apply_mounted_import"](args, "owner", "owned synthetic password")
                    if fault == "none":
                        result = run()
                        complete = (private/names["completed"]).read_bytes()
                        actual = json.loads(complete)
                        self.assertEqual(actual["phase"], "mounted_import_readback_complete_no_start")
                        self.assertEqual(actual["imported"], RESTORE["sha"]((private/names["imported"]).read_bytes()))
                        self.assertIs(actual["serviceStartAuthorized"], False)
                        self.assertEqual(result, {"status": "mounted_pair_import_observed_without_start",
                                                  "serviceStarted": False, "nativeReopenChecked": False,
                                                  "startupAuthorized": False, "importCompletionSHA256": RESTORE["sha"](complete)})
                        self.assertEqual(readbacks, ["application", "storage"]*2)
                    else:
                        with self.assertRaises(ValueError):
                            run()
                    recorded = private/names["imported"]
                    self.assertEqual(recorded.is_file(), fault in ("none", "final"))
                    self.assertEqual((private/names["completed"]).is_file(), fault == "none")
                    if recorded.is_file():
                        actual = json.loads(recorded.read_bytes())
                        self.assertEqual(actual["phase"], "mounted_import_observation_before_final_fence")
                        self.assertEqual(actual["created"], RESTORE["sha"]((private/names["created"]).read_bytes()))
                        self.assertEqual(actual["archive"], archive_sha)
                        self.assertIs(actual["serviceStartAuthorized"], False)
                    self.assertEqual(bool(synced), fault in ("none", "final"))
                    old_effects = list(effects)
                    if fault == "stale-volume":
                        self.assertFalse(effects)
                        self.assertFalse((private/names["prepare"]).exists())
                    else:
                        with self.assertRaisesRegex(ValueError, "already attempted"):
                            run()
                        self.assertEqual(effects, old_effects)
                self.assertFalse(guarded)
                self.assertEqual((pair/"media.tgz").read_bytes(), old_content)
                self.assertEqual(intent.read_bytes(), original)
                self.assertFalse((new_app/"state.json.lock").exists())

    @unittest.skipUnless(os.getenv("HAPPY_COLD_MOUNTED_VERIFIER"), "owned native V9 archive verifier unavailable")
    def test_offline_mounted_list_uses_exact_original_native_proof(self):
        native = Path(os.environ["HAPPY_COLD_MOUNTED_VERIFIER"]).resolve()
        native_sha = RESTORE["sha"](native.read_bytes())
        info = json.loads(subprocess.check_output([str(native), "version", "--json"]))
        arch = info["goarch"]
        self.assertIn(arch, ("amd64", "arm64"))
        self.assertEqual((info["goos"], info["source"]), ("linux", "clean"))
        wrong_arch = "arm64" if arch == "amd64" else "amd64"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            pair = root/"happy-pair.abcdefgh"
            receipt = root/"happy-storage-upgrade.abcdefgh"
            for child in (pair, receipt):
                child.mkdir(mode=0o700)
            active, trash, folder = "f-"+"4"*32, "f-"+"5"*32, "d-"+"6"*32
            blob, removed = "b-"+"7"*32, "b-"+"8"*32
            payload, removed_payload = b"owned v9 media bytes", b"original trash bytes"
            sha, removed_sha = RESTORE["sha"](payload), RESTORE["sha"](removed_payload)
            binding = dict(store="fs-"+"1"*32, owner="2"*64, epoch="3"*64,
                           largeMediaProfile="mounted-media-v1")
            encode = lambda obj: json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()
            reg = encode({**binding, "mediaRoot": PAIR.MEDIA})
            n = "approved.wav"
            def item(fid, backing, name, contents, digest, trashed):
                return dict(ownerId=binding["owner"], ownerEpoch=binding["epoch"], blobId=backing,
                            item=dict(id=fid, name=name, bytes=len(contents), sha256=digest,
                                      revision=2 if trashed else 1, trashed=trashed))
            catalog = encode(dict(format="happy-owned-folders-v9",
                index=dict(schema=1, storeId=binding["store"], generation=5, catalogVersion=0,
                           records=[item(active, blob, n, payload, sha, False),
                                    item(trash, removed, "removed.wav", removed_payload, removed_sha, True)],
                           stages=[], intents=[], receipts=[]),
                namespace=dict(binding=binding, version=5,
                               nodes={folder: dict(Parent="root", Name="media", Rev=4),
                                      "root": dict(Parent="", Name="root", Rev=2)},
                               files={active: folder, trash: folder}, fileTrashOps=1)))
            archive_app = ARCHIVE(pair/"app.tgz", [(".", None), ("./state.json", b"{}"),
                                  ("./"+PAIR.APP_REGISTRATION, reg)])
            original_image = "sha256:"+"9"*64

            def capture(current_payload=payload, platform=arch, verifier_sha=native_sha, descriptor=True):
                blobs = [("./private-files-v1/"+removed, removed_payload)]
                if current_payload is not None:
                    blobs.insert(0, ("./private-files-v1/"+blob, current_payload))
                archive_media = ARCHIVE(pair/"media.tgz", [(".", None), ("./private-files-v1", None),
                    ("./private-files-v1/index.json", catalog), *blobs])
                manifest = wire(dict(version=1, generation="1"*32, app=archive_app, media=archive_media))
                save(pair/"manifest.json", manifest)
                desc = dict(mediaType="application/vnd.oci.image.manifest.v1+json", size=321,
                            digest="sha256:"+"b"*64, platform=dict(os="linux", architecture=platform))
                target = {**desc, "digest": "sha256:"+"c"*64}
                plan = dict(version=2, source="3"*64, project="original", pair=pair.name, image=ID,
                            originalImage=original_image, manifestSHA256=RESTORE["sha"](manifest),
                            mountedCatalogSHA256=verifier_sha,
                            hub=dict(source="docker.io/example/happy@"+original_image, target=SOURCE,
                                     sourceDescriptor=desc if descriptor else None, targetDescriptor=target),
                            app=dict(Source=str(root/"old-app")), media=dict(Source=str(root/"old-files")),
                            applicationIdentity=[1, 2], storageIdentity=[1, 3],
                            sourceStartedAt="2026-12-01T00:00:00Z", sourceFinishedAt="2026-12-02T00:00:00Z")
                data = wire(plan)
                save(receipt/"intent.json", data)
                return plan, RESTORE["sha"](data)

            plan, stamp = capture()
            real_run = subprocess.run
            calls = []
            def check_only_native(argv, *args, **kwargs):
                self.assertTrue(argv[0].startswith("/proc/self/fd/"))
                self.assertIn(tuple(argv[1:]), (("version", "--json"), ("folders-cold-catalog-check",)))
                calls.append(tuple(argv[1:]))
                return real_run(argv, *args, **kwargs)
            def forbidden(*args, **kwargs):
                self.fail("V9 offline lookup tried credentials, extraction, journal or Docker")
            def lookup(stamp, options=("--name", n), verifier=str(native), digest=native_sha):
                output = io.StringIO()
                flags = [] if verifier is None else [
                    "--mounted-catalog-verifier", verifier, "--mounted-catalog-verifier-sha256", digest]
                argv = ["paired-restore-hub.py", "list-known-files", "--upgrade-receipt", str(receipt),
                        "--intent-sha256", stamp, *flags, *options]
                with patch("sys.argv", argv), redirect_stdout(output), patch("subprocess.run", check_only_native), \
                        patch("builtins.input", forbidden), patch.object(PAIR, "stage", forbidden), \
                        patch.dict(RESTORE["ST"], save_record=forbidden, docker_connection=forbidden):
                    try:
                        RESTORE["main"]()
                    except SystemExit:
                        self.assertEqual(output.getvalue(), "")
                        raise
                return json.loads(output.getvalue())

            wanted = {"status": "restore_known_file_candidates", "files": [
                {"fileId": active, "name": n, "sha256": sha}]}
            self.assertEqual(lookup(stamp), wanted)
            self.assertEqual(calls, [("version", "--json"), ("folders-cold-catalog-check",)])
            self.assertEqual(lookup(stamp, options=()), wanted)
            internal = RESTORE["read_mounted_source"](pair, receipt/"intent.json", plan, str(native), native_sha, arch)
            self.assertEqual(internal["registrationSHA256"], RESTORE["sha"](reg))
            self.assertEqual(internal["catalogSHA256"], RESTORE["sha"](catalog))

            for capture_args, options in (
                ({}, {"verifier": None}), ({}, {"digest": "a"*64}), ({}, {"options": ("--name", "removed.wav")}),
                ({"current_payload": None}, {}), ({"current_payload": b"x"+payload[1:]}, {}),
                ({"platform": wrong_arch}, {}), ({"descriptor": False}, {}),
            ):
                _, current = capture(**capture_args)
                with self.subTest(capture_args=capture_args, options=options), \
                        self.assertRaisesRegex(SystemExit, "Backup file list not confirmed"):
                    lookup(current, **options)

            # A replacement symlink is neither the approved pair nor a
            # permitted archive route, even when it resolves to exact bytes.
            _, current = capture()
            sibling = root/"moved-pair"
            pair.rename(sibling)
            pair.symlink_to(sibling, target_is_directory=True)
            with self.assertRaisesRegex(SystemExit, "Backup file list not confirmed"):
                lookup(current)
            self.assertEqual({p.name for p in receipt.iterdir()}, {"intent.json"})
            self.assertEqual({p.name for p in sibling.iterdir()}, {"manifest.json", "app.tgz", "media.tgz"})

    def test_exact_verified_pair_yields_only_new_owner_projection_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source_app, source_files, next_files = (root / x for x in ("old-app", "old-files", "next-files"))
            pair, receipt, staging = (root / x for x in (
                "happy-pair.abcdefgh", "happy-storage-upgrade.abcdefgh", "staging"))
            for dest in (source_app, source_files, next_files, pair, receipt, staging):
                dest.mkdir(mode=0o700)
            payload = b"private synthetic file"
            item, removed_id = "f-" + "c" * 32, "f-" + "f" * 32
            blob, removed_blob = "b-" + "d" * 32, "b-" + "e" * 32
            name, removed_name = "对照.txt", "不恢复.txt"
            digest = RESTORE["sha"](payload)
            bind = dict(store="fs-"+"a"*32, epoch="b"*64, owner="c"*64)
            reg = json.dumps(dict(store=bind["store"], owner=bind["owner"], epoch=bind["epoch"], mediaRoot=PAIR.MEDIA), separators=(",", ":")).encode()
            state = wire({"fixture": "old state"})
            app_entries = dict(zip(("state.json", "state.json.identity-required", PAIR.APP_REGISTRATION,
                                    "management-tls.json", "management-ca.pem", "password-policy.json"),
                                   (state, b"happy-identity-required-v1\n", reg,
                                    wire(dict(certificatePEM="old public cert", privateKeyPEM="old private key")), b"old public ca", b"old policy")))
            a = ARCHIVE(pair/"app.tgz", [(".", None), *((f"./{k}", v) for k, v in app_entries.items())])
            index = wire(dict(format="happy-owned-folders-v8",
                index=dict(schema=1, storeId=bind["store"], generation=1, catalogVersion=0, stages=[],
                           intents=[], receipts=[], records=[dict(ownerId=bind["owner"], ownerEpoch=bind["epoch"],
                               blobId=blob, item=dict(id=item, name=name, bytes=len(payload), sha256=digest,
                                                      revision=1, trashed=False)),
                               dict(ownerId=bind["owner"], ownerEpoch=bind["epoch"], blobId=removed_blob,
                                    item=dict(id=removed_id, name=removed_name, bytes=len(payload), sha256=digest,
                                              revision=1, trashed=True))]),
                namespace=dict(binding=bind, files={item: {}, removed_id: {}})))
            m = ARCHIVE(pair/"media.tgz", [(".", None), ("./private-files-v1", None),
                ("./private-files-v1/index.json", index), ("./private-files-v1/"+blob, payload),
                ("./private-files-v1/"+removed_blob, payload)])
            manifest = wire(dict(version=1, generation="1"*32, app=a, media=m))
            save(pair/"manifest.json", manifest)
            old = "sha256:" + "7" * 64
            plan = dict(version=2, source="3"*64, project="original", pair=pair.name, image=ID, originalImage=old,
                manifestSHA256=RESTORE["sha"](manifest),
                hub=dict(source="docker.io/example/happy@" + old, target=SOURCE, targetDescriptor=None),
                app=dict(Source=str(source_app)), media=dict(Source=str(source_files)),
                applicationIdentity=[1, 2], storageIdentity=[1, 3],
                sourceStartedAt="2026-12-01T00:00:00Z", sourceFinishedAt="2026-12-02T00:00:00Z")
            intent = wire(plan)
            save(receipt/"intent.json", intent)
            def lookup(*selection):
                output = io.StringIO()
                def forbidden(*a, **kw):
                    self.fail("offline list opened credentials, Docker, a subprocess or journal")
                args = ["paired-restore-hub.py", "list-known-files", "--upgrade-receipt", str(receipt),
                        "--intent-sha256", RESTORE["sha"](intent), *selection]
                real_open = os.open
                def read_only(path, flags, *args, **kwargs):
                    self.assertFalse(flags & (os.O_CREAT | os.O_WRONLY | os.O_RDWR | os.O_TRUNC | os.O_APPEND))
                    return real_open(path, flags, *args, **kwargs)
                with patch("sys.argv", args), redirect_stdout(output), \
                        patch("builtins.input", forbidden), patch("subprocess.run", forbidden), \
                        patch("subprocess.Popen", forbidden), patch("os.open", read_only), \
                        patch.object(PAIR, "stage", forbidden), \
                        patch.dict(RESTORE["ST"], save_record=forbidden, docker_connection=forbidden), \
                        patch.dict(RESTORE["main"].__globals__, read_owner_password=forbidden):
                    try:
                        RESTORE["main"]()
                    except SystemExit:
                        self.assertEqual(output.getvalue(), "", "invalid pair must not disclose partial file rows")
                        raise
                self.assertTrue(output.getvalue().isascii(), "names must not be printed as terminal controls")
                return json.loads(output.getvalue())
            expected_listing = {"status": "restore_known_file_candidates",
                                "files": [{"fileId": item, "name": name, "sha256": digest}]}
            self.assertEqual(lookup(), expected_listing)
            self.assertEqual(lookup("--name", name), expected_listing)
            for invalid_name in ("missing.txt", removed_name, "../" + name, "fake\x1b[0m.txt"):
                with self.subTest(invalid_name=repr(invalid_name)), \
                        self.assertRaisesRegex(SystemExit, "Backup file list not confirmed"):
                    lookup("--name", invalid_name)
            save(receipt/"intent.json", intent + b" ")
            try:
                with self.assertRaisesRegex(SystemExit, "Backup file list not confirmed"):
                    lookup()
            finally:
                save(receipt/"intent.json", intent)
            self.assertEqual({p.name for p in receipt.iterdir()}, {"intent.json"})
            self.assertEqual({p.name for p in pair.iterdir()}, {"manifest.json", "app.tgz", "media.tgz"})
            original_media = (pair/"media.tgz").read_bytes()
            save(pair/"media.tgz", original_media + b"stale")
            try:
                with self.assertRaisesRegex(SystemExit, "Backup file list not confirmed"):
                    lookup()
            finally:
                save(pair/"media.tgz", original_media)

            original_intent = intent
            for invalid in ("file\u202e.txt", "nested/file.txt", removed_name):
                broken_index = json.loads(index)
                broken_index["index"]["records"][0]["item"]["name"] = invalid
                bad_media = ARCHIVE(pair/"media.tgz", [(".", None), ("./private-files-v1", None),
                    ("./private-files-v1/index.json", wire(broken_index)), ("./private-files-v1/"+blob, payload),
                    ("./private-files-v1/"+removed_blob, payload)])
                bad_manifest = wire(dict(version=1, generation="1"*32, app=a, media=bad_media))
                save(pair/"manifest.json", bad_manifest)
                intent = wire({**plan, "manifestSHA256": RESTORE["sha"](bad_manifest)})
                save(receipt/"intent.json", intent)
                with self.subTest(catalog=repr(invalid)), self.assertRaisesRegex(SystemExit, "Backup file list not confirmed"):
                    lookup()
            intent = original_intent
            save(receipt/"intent.json", intent)
            save(pair/"manifest.json", manifest)
            save(pair/"media.tgz", original_media)
            def chosen(path=next_files, reference=SOURCE):
                return RESTORE["selected_pair"](str(receipt), RESTORE["sha"](intent), project=NEW_PROJECT,
                                                media=str(path), reference=reference, arch="amd64")
            with patch.dict(RESTORE["ST"], host_identity=lambda path: (2, 4)):
                _, original, approved, chosen_pair, _ = chosen()
                self.assertEqual((original, approved, chosen_pair), (intent, plan, pair))
                with self.assertRaises(ValueError):
                    chosen(source_files)
                with self.assertRaises(ValueError):
                    chosen(reference=SOURCE[:-1]+"e")
            stage = PAIR.stage(str(chosen_pair), plan["manifestSHA256"], str(staging), verify_legacy_v8=True)
            PAIR.verify_staged(str(pair), plan["manifestSHA256"], str(stage/"app"), str(stage/"media"),
                               verify_legacy_v8=True)
            self.assertEqual((stage/"media/private-files-v1"/blob).read_bytes(), payload)
            media_transfer = io.BytesIO()
            self.assertEqual(RESTORE["approved_media_transfer"](pair, plan["manifestSHA256"], media_transfer), m)
            self.assertEqual(media_transfer.read(), (pair/"media.tgz").read_bytes())
            observed_media = RESTORE["transfer_inventory"](media_transfer, "storage")
            self.assertEqual(observed_media["private-files-v1/"+blob], ("file", len(payload), digest))

            def projector(raw):
                doc = json.loads(raw)
                self.assertEqual(set(doc), {"state", "marker", "registration", "username", "password", "oldCert", "oldCA", "tls", "ca", "policy"})
                self.assertEqual(base64.b64decode(doc["state"]), state)
                self.assertEqual(base64.b64decode(doc["registration"]), reg)
                self.assertEqual(base64.b64decode(doc["oldCert"]), b"old public cert")
                self.assertEqual(base64.b64decode(doc["tls"]), b"new TLS")
                self.assertNotIn(b"old private key", b" ".join(base64.b64decode(doc[k])
                    for k in ("state", "marker", "registration", "oldCert", "oldCA", "tls", "ca")))
                return b'{"fixture":"fresh state"}'
            fresh, retained, old_digests = RESTORE["request_projection"](stage/"app", "owner", "fixture-only", b"new TLS", b"new CA", b"new policy", projector)
            self.assertEqual(fresh, b'{"fixture":"fresh state"}')
            self.assertEqual(set(retained), {"state.json.identity-required", PAIR.APP_REGISTRATION})
            self.assertEqual(old_digests["management-tls.json"], RESTORE["sha"](app_entries["management-tls.json"]))
            self.assertNotIn("management-tls.json", retained)
            stream = io.BytesIO()
            files = {"management-tls.json": b"new TLS", "management-ca.pem": b"new CA",
                     "password-policy.json": b"new policy"}
            produced = RESTORE["application_transfer"](stream, fresh, retained, files)
            self.assertEqual(set(produced), set(app_entries))
            self.assertEqual(produced["management-ca.pem"][2], RESTORE["sha"](b"new CA"))
            self.assertNotEqual(produced["management-ca.pem"][2], old_digests["management-ca.pem"])
            with self.assertRaises(ValueError):
                RESTORE["application_transfer"](io.BytesIO(), fresh, {**retained, "state.json.lock": b"x"}, files)
            save(stage/"app"/"unknown-provider-token", b"not portable")
            with self.assertRaisesRegex(ValueError, "unsupported_application_archive"):
                RESTORE["request_projection"](stage/"app", "owner", "fixture-only", b"new TLS", b"new CA", b"new policy", projector)
            self.assertEqual((receipt/"intent.json").read_bytes(), intent)
            self.assertEqual(list(source_app.iterdir()), [])
            self.assertEqual(list(source_files.iterdir()), [])
            self.assertEqual(list(next_files.iterdir()), [])

            old_app = {"Source": str(source_app), "Name": "old_happy_data"}
            old_media = {"Source": str(source_files)}
            dst_app = {"Source": str(root/"new-volume"), "Name": NEW_PROJECT+"_happy_data"}
            dst_media = {"Source": str(next_files)}
            plan.update(app=old_app, media=old_media, engine="owned-engine", origin="https://localhost:16666")
            intent = wire(plan)
            save(receipt/"intent.json", intent)
            args = SimpleNamespace(image=SOURCE, arch="amd64", project=NEW_PROJECT,
                storage_dir=str(next_files), version="v1.2.3", commit="4"*40, file_sha256=digest, file_id=item,
                port=18041, subnet="172.30.93.0/24", upgrade_receipt=receipt,
                intent_sha256=RESTORE["sha"](intent), native_verifier=Path("/verified-native"),
                native_verifier_sha256="5"*64)
            test = self
            cid = "6"*64

            def phase_present(phase):
                return (args.private_dir / f".happy-pair-restore-{NEW_PROJECT}-{phase}.json").is_file()

            class Target:
                engine, image, raw_model = "owned-engine", ID, b"verified-model"
                docker, env, network = ["docker", "--host", "owned"], {}, "restore-network"
                def __init__(self, *a):
                    pass
                def verify_target_base(self):
                    pass
                def no_target_project(self):
                    test.assertFalse(effects)
                def candidate_peers(self):
                    if preview_peer:
                        return [("7"*64, "another-project", "other", [{"Type": "bind", "Source": "/other"}])]
                    return []
                def project_call(self, *op, **kw):
                    test.assertEqual(op, ("create", "--no-build", "--pull", "never", "--no-recreate", "happy"))
                    test.assertTrue(phase_present("prepare"))
                    test.assertFalse(phase_present("created"))
                    effects.append("create")
                    if fault == "create":
                        raise TimeoutError("synthetic create response lost")
                def created_selection(self):
                    return cid
                def inspect(self, selected, status, **kw):
                    test.assertEqual(selected, cid)
                    test.assertEqual(status == "running", "start" in effects)
                    return ({"Created": "original creation", "NetworkSettings": {"Networks": {
                            self.network: {"NetworkID": "network"}}},
                            "State": {"Health": {"Status": "healthy"}, "StartedAt": "start"}},
                           dst_app, dst_media)
                def backing(self, app, media):
                    test.assertEqual((app, media), (dst_app, dst_media))
                    return "volume", "network", ((2, 3), (2, 4))
                def call(self, *op, **kw):
                    if op == ("container", "start", cid):
                        test.assertTrue(phase_present("starting"))
                        test.assertEqual(effects[-2:], ["import-storage", "read-storage"])
                        effects.append("start")
                        if fault == "start":
                            raise TimeoutError("synthetic start response lost")
                    else:
                        test.assertEqual(op[:3], ("container", "exec", cid))
                        test.assertEqual(op[-1], digest)
                        final_reads.append(op)
                    return b""

            class Import:
                def __init__(self, docker, env, image, arch, mounts, verify):
                    self.verify = verify
                    test.assertEqual(mounts, {"application": dst_app["Source"], "storage": dst_media["Source"]})
                def unpack(self, role, stream, identity):
                    self.verify()
                    test.assertTrue(phase_present("created"))
                    test.assertFalse(phase_present("starting"))
                    stream.seek(0)
                    received[role] = stream.read()
                    effects.append("import-" + role)
                    if fault == "import":
                        raise TimeoutError("synthetic import response lost")
                    self.verify()
                def readback(self, role, scratch, identity, inventory):
                    self.verify()
                    test.assertEqual(RESTORE["transfer_inventory"](io.BytesIO(received[role]), role), inventory)
                    effects.append("read-" + role)
                    self.verify()

            def owner_status(c, image, *, execute, installation):
                test.assertEqual(c, cid)
                installation["verify_roots_and_tls"](((2, 3), (2, 4)))
                return {"status": "owner_enrolled_login_not_checked"}

            @contextmanager
            def local(path, sha, arch, revision):
                test.assertEqual((path, sha, arch, revision), (Path("/verified-native"), "5"*64, "amd64", "4"*40))
                def project(request, *, preflight=False):
                    if preflight:
                        decoded = json.loads(request)
                        test.assertNotIn("username", decoded)
                        test.assertNotIn("password", decoded)
                        test.assertEqual(base64.b64decode(decoded["registration"]), reg)
                        preflights.append(True)
                        if preview_drift:
                            save(args.private_dir/"management-ca.pem", b"changed during preview")
                        return b"docker_pair_restore_profile_confirmed\n"
                    projection_dispatches.append(True)
                    if fault == "projection":
                        raise TimeoutError("local projection response lost")
                    if fault == "policy":
                        raise ValueError("actual native policy refusal modeled")
                    return projector(request)
                yield project

            def peers(*a):
                new_peer = (fault == "peer" or (fault == "late-peer" and final_reads) or
                            (fault == "after-observation" and (phase_present("observation") or phase_present("verified"))))
                return (("7"*64, "unreviewed", "service",
                         [{"Type": "bind", "Source": "/alias-looking-unrelated"}]),) if new_peer else ()

            stable = ["create", "import-application", "read-application", "import-storage", "read-storage", "start"]
            for fault, expected in ((None, stable), ("alias", []), ("projection", []), ("policy", []), ("late-peer", stable),
                                    ("after-observation", stable),
                                    ("peer", stable[:1]), ("create", stable[:1]), ("import", stable[:2]), ("start", stable)):
                with self.subTest(fault=fault):
                    effects, received, projection_dispatches, final_reads, preflights = [], {}, [], [], []
                    preview_drift = False
                    preview_peer = False
                    private = root/("private-" + str(fault))
                    private.mkdir(mode=0o700)
                    args.private_dir = private
                    for name, data in files.items():
                        save(private/name, data)
                    physical = lambda path: (1, 3) if fault == "alias" else (2, 4)
                    def apply():
                        return RESTORE["apply_restore"](args, "owner", "fixture-only")
                    with patch.dict(RESTORE["apply_restore"].__globals__, RestoreTarget=Target, RestoreImport=Import),                             patch.dict(RESTORE["ST"], host_identity=physical, recovery_peer_snapshot=peers,
                                       check_owner_status=owner_status,
                                       running_storage_registration=lambda *a: (False, bytes.fromhex(RESTORE["sha"](reg)))),                             patch.dict(RESTORE["HUB"], check_management_port=lambda *a: None),                             patch.dict(RESTORE["apply_restore"].__globals__, local_projector=local):
                        if fault is None:
                            argv = ["paired-restore-hub.py", "--check-new-restore"]
                            for name, value in vars(args).items():
                                argv += ["--" + name.replace("_", "-"), str(value)]
                            output = io.StringIO()
                            def forbidden(*a, **kw):
                                self.fail("preview asked for a password, staged files or changed Engine/journal")
                            with patch("sys.argv", argv), redirect_stdout(output), \
                                    patch("builtins.input", forbidden), patch("sys.stdin.isatty", return_value=False), \
                                    patch.dict(RESTORE["main"].__globals__, read_owner_password=forbidden), \
                                    patch.dict(RESTORE["ST"], save_record=forbidden), patch.object(PAIR, "stage", forbidden):
                                RESTORE["main"]()
                                self.assertEqual(json.loads(output.getvalue()), {
                                    "status": "isolated_restore_preflight_checked", "ownerPasswordChecked": False,
                                    "applicationVolumeCreated": False, "serviceStarted": False, "applyAuthorized": False})
                                output.truncate(0)
                                output.seek(0)
                                preview_drift = True
                                with self.assertRaisesRegex(SystemExit, "Restore preflight not confirmed"):
                                    RESTORE["main"]()
                                self.assertEqual(output.getvalue(), "")
                                preview_drift = False
                                save(private/"management-ca.pem", files["management-ca.pem"])
                                preview_peer = True
                                with self.assertRaisesRegex(SystemExit, "Restore preflight not confirmed"):
                                    RESTORE["main"]()
                                self.assertEqual(output.getvalue(), "")
                                preview_peer = False
                            self.assertEqual(preflights, [True, True])
                            self.assertEqual(projection_dispatches, [])
                            self.assertEqual(effects, [])
                            self.assertEqual(set(x.name for x in private.iterdir()), set(files))
                            result = apply()
                            self.assertEqual(result["status"], "isolated_restore_healthy")
                            self.assertFalse(result["loginAndDownloadChecked"])
                            self.assertTrue(phase_present("observation"))
                            self.assertFalse(phase_present("verified"))
                        elif fault == "after-observation":
                            argv = ["paired-restore-hub.py", "--apply-new-restore"]
                            for name, value in vars(args).items():
                                argv += ["--" + name.replace("_", "-"), str(value)]
                            output = io.StringIO()
                            with patch("sys.argv", argv), redirect_stdout(output), \
                                    patch("sys.stdin.isatty", return_value=True), \
                                    patch("sys.stdout.isatty", return_value=True), \
                                    patch("builtins.input", return_value="owner"), \
                                    patch.dict(RESTORE["main"].__globals__, read_owner_password=lambda: "fixture-only"):
                                with self.assertRaisesRegex(SystemExit, "Isolated restore not confirmed"):
                                    RESTORE["main"]()
                            self.assertEqual(output.getvalue(), "")
                            self.assertFalse(phase_present("verified"), "an unfinished transaction kept a success receipt")
                            path = private / f".happy-pair-restore-{NEW_PROJECT}-observation.json"
                            body = json.loads(path.read_bytes())
                            self.assertEqual(body["phase"], "restore_observation_before_final_fence")
                            self.assertEqual(set(body), {"version", "phase", "starting", "container"})
                        else:
                            with self.assertRaises((ValueError, TimeoutError)):
                                apply()
                            self.assertFalse(phase_present("verified"))
                        if expected:
                            snapshot = {f.name: f.read_bytes() for f in private.iterdir()}
                            with self.assertRaisesRegex(ValueError, "restore_already_attempted"):
                                apply()
                            self.assertEqual(snapshot, {f.name: f.read_bytes() for f in private.iterdir()})
                            self.assertEqual(len(projection_dispatches), 1)
                        else:
                            self.assertFalse(phase_present("prepare"))
                    self.assertEqual(effects, expected)
                    self.assertEqual((receipt/"intent.json").read_bytes(), intent)
                    self.assertEqual((pair/"manifest.json").read_bytes(), manifest)
                    self.assertEqual(list(source_app.iterdir()), [])
                    self.assertEqual(list(source_files.iterdir()), [])


    @unittest.skipUnless(os.getenv("HAPPY_PAIR_NATIVE_FIXTURE"), "owned native helper transport fixture unavailable")
    def test_sealed_local_native_helper_executes_exact_reviewed_elf(self):
        path = Path(os.environ["HAPPY_PAIR_NATIVE_FIXTURE"])
        digest = RESTORE["sha"](path.read_bytes())
        with RESTORE["local_projector"](path, digest, "amd64", "4"*40) as projector:
            self.assertEqual(json.loads(projector(b"x")), {"fixture": "projected"})
        for sha, rev in (("a"*64, "4"*40), (digest, "5"*40)):
            with self.assertRaisesRegex(ValueError, "(changed|revision_changed)"):
                with RESTORE["local_projector"](path, sha, "amd64", rev):
                    self.fail("unapproved verifier executed projection")

    def test_terminal_fallback_does_not_read_an_echoed_password(self):
        reads = []
        def unsafe(prompt):
            warnings.warn("echo would be enabled", GetPassWarning)
            reads.append(prompt)
            raise AssertionError("echoed password must not be read")
        with patch.dict(RESTORE["read_owner_password"].__globals__, getpass=unsafe):
            with self.assertRaises(GetPassWarning):
                RESTORE["read_owner_password"]()
        self.assertEqual(reads, [])

    def test_mount_coordinate_rejects_aliases_and_subtrees(self):
        roots = {"/original": ("8:9", "/nas/source"),
                 "/alternate-name": ("8:9", "/nas/source"),
                 "/path-looks-disjoint": ("8:9", "/nas/source/empty-child"),
                 "/bind-parent": ("8:9", "/nas"),
                 "/new-sibling": ("8:9", "/nas/new"),
                 "/new-device": ("8:10", "/nas/source")}
        with patch.dict(RESTORE["require_disjoint_mounts"].__globals__, mount_source=roots.__getitem__):
            for location in ("/alternate-name", "/path-looks-disjoint", "/bind-parent"):
                with self.assertRaisesRegex(ValueError, "restore_overlaps_original_root"):
                    RESTORE["require_disjoint_mounts"](location, ["/original"])
            for location in ("/new-sibling", "/new-device"):
                self.assertEqual(RESTORE["require_disjoint_mounts"](location, ["/original"]), roots[location])

    def test_selected_file_root_needs_durable_filesystem_before_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            media, old_app, old_media = (root / role for role in ("new-files", "old-app", "old-files"))
            for directory in (media, old_app, old_media):
                directory.mkdir(mode=0o700)
            fd = os.open(media, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                mnt_id, = [line.split()[1] for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
                           if line.startswith("mnt_id:")]
            finally:
                os.close(fd)

            mountinfo = Path("/proc/self/mountinfo")
            read_text = Path.read_text
            actual = mountinfo.read_text().splitlines()
            self.assertEqual(sum(line.split()[0] == mnt_id for line in actual), 1)

            def filesystem(backing):
                rows = []
                for line in actual:
                    row = line.split()
                    if row[0] == mnt_id:
                        row[row.index("-") + 1] = backing
                    rows.append(" ".join(row))
                text = "\n".join(rows) + "\n"
                return lambda path, *a, **kw: text if path == mountinfo else read_text(path, *a, **kw)

            approved = {"project": "happy-original", "hub": {"target": SOURCE, "targetDescriptor": None},
                        "app": {"Source": str(old_app)}, "media": {"Source": str(old_media)},
                        "applicationIdentity": [1, 1], "storageIdentity": [1, 2]}
            intent = root / "intent.json"
            scope = RESTORE["selected_pair"].__globals__
            options = SimpleNamespace(private_dir=root / "private", image=SOURCE, arch="amd64", project=NEW_PROJECT,
                                      storage_dir=str(media), version="v1.2.3", commit="4"*40, file_sha256="5"*64,
                                      file_id="f-"+"6"*32, upgrade_receipt=root, intent_sha256="7"*64)

            def forbidden(*a, **kw):
                self.fail("tmpfs preflight reached the Engine or wrote a restore record")

            with patch.dict(scope, reviewed_pair=lambda *_: (intent, b"original", approved, root / "pair"),
                            RestoreTarget=forbidden), patch.dict(RESTORE["ST"], host_identity=lambda _: (2, 4),
                                                                 save_record=forbidden), \
                    patch.object(PAIR, "private_parent", side_effect=Path):
                with patch.object(Path, "read_text", filesystem("tmpfs")):
                    self.assertEqual(RESTORE["mount_source"](str(media)),
                                     RESTORE["require_disjoint_mounts"](str(media), [str(old_app), str(old_media)]))
                    for action in (lambda: RESTORE["check_new_restore"](options),
                                   lambda: RESTORE["apply_restore"](options, "owner", "fixture-only")):
                        with self.assertRaisesRegex(ValueError, "restore_media_requires_durable_filesystem"):
                            action()
                for kind in ("ext4", "xfs"):
                    with self.subTest(filesystem=kind), patch.object(Path, "read_text", filesystem(kind)):
                        result = RESTORE["selected_pair"](root, options.intent_sha256, project=NEW_PROJECT,
                                                          media=str(media), reference=SOURCE, arch="amd64")
                        self.assertEqual(result, (intent, b"original", approved, root / "pair", (2, 4)))
            self.assertEqual(set(root.iterdir()), {media, old_app, old_media})
            self.assertEqual(list(media.iterdir()), [])

    @unittest.skipUnless(os.getenv("HAPPY_COMPOSE_PARSER"), "stock Compose renderer not selected")
    def test_target_uses_only_canonical_standard_compose(self):
        class StockRender(RESTORE["RestoreTarget"]):
            def project_call(self, *args, timeout=15):
                return subprocess.check_output([os.environ["HAPPY_COMPOSE_PARSER"], *self.compose[1:], *args],
                                               env=self.env, input=self.canonical, cwd=ROOT, timeout=timeout)
        revision = "4"*40
        def metadata(argv, env, timeout, **limits):
            if argv[1] == "context":
                return wire("unix:///var/run/docker.sock")
            if argv[3:5] == ["info", "--format"]:
                return b"owned-engine"
            self.assertEqual(argv[3:5], ["image", "inspect"])
            return wire([ID, [SOURCE], "10001:10001", "linux", "amd64", ["/usr/local/bin/happy"],
                         "https://github.com/huluohu/Happy", "v1.2.3", revision])
        target = StockRender(NEW_PROJECT, "/owned/new-media", 18041, "172.30.93.0/24", SOURCE, "amd64",
                             "v1.2.3", revision, {"image": ID}, execute=metadata)
        target.verify_target_base()
        self.assertEqual(target.canonical, (ROOT/"docker-compose.yml").read_bytes())
        model = target.model["services"]["happy"]
        self.assertEqual([m["target"] for m in model["volumes"]], [PAIR.STATE, PAIR.MEDIA])
        self.assertEqual(model["ports"][0]["published"], "18041")
        self.assertEqual(model["image"], SOURCE)

    def test_import_uses_two_independent_bind_roots_and_strict_readback(self):
        with tempfile.TemporaryDirectory() as tmp:
            effects = []
            def spawn(argv, **kwargs):
                self.assertTrue(kwargs["check"])
                self.assertEqual(kwargs["stdin"].read(), b"archive")
                self.assertIn("--network", argv)
                self.assertIn("none", argv)
                mount = argv[argv.index("--mount") + 1]
                self.assertEqual(mount, "type=bind,src=/new/app,dst=/var/lib/happy")
                self.assertIn('test -z "$(find', argv[argv.index("-c") + 1])
                effects.append("import")
            engine = RESTORE["RestoreImport"](["docker", "--host", "owned-fixture"], {}, ID, "amd64",
                {"application": "/new/app", "storage": "/new/media"}, lambda: effects.append("verify"), spawn)
            engine.unpack("application", io.BytesIO(b"archive"), "1:2")
            path = Path(tmp)/"media.tgz"
            ARCHIVE(path, [(".", None), ("./private-files-v1", None), ("./private-files-v1/index.json", b"{}")])
            expected = RESTORE["transfer_inventory"](io.BytesIO(path.read_bytes()), "storage")
            def capture(argv, env, out, limit, popen, timeout):
                self.assertEqual(argv[argv.index("--mount") + 1],
                                 "type=bind,src=/new/media,dst=/var/lib/happy-storage,readonly")
                effects.append("readback")
                out.write(path.read_bytes())
            engine.readback("storage", tmp, "1:3", expected, capture=capture)
            self.assertEqual(effects, ["verify", "import", "verify", "verify", "readback", "verify"])
            ARCHIVE(path, [(".", None), ("./private-files-v1", None), ("./private-files-v1/index.json", b"{ }")])
            with self.assertRaisesRegex(ValueError, "restore_mount_bytes_changed"):
                engine.readback("storage", tmp, "1:3", expected, capture=capture)


if __name__ == "__main__":
    unittest.main()
