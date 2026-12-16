#!/usr/bin/env python3
import importlib.util
import sys
sys.dont_write_bytecode=True
from pathlib import Path
import os
import hashlib
import io
import json
import tempfile
import subprocess
from unittest import mock, TestCase, main
from subprocess import CompletedProcess

path=Path(__file__).resolve().parents[1]/"docker"/"restore-cold-volume.py"
spec=importlib.util.spec_from_file_location("restore_volume", path)
tool=importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

ID="sha256:"+"1"*64
BASE=["docker","run","--rm","--pull","never","--network","none","--read-only","--user","10001:10001"]

def volume_observation(name, suffix, *, options=None, mountpoint=None, created="2026-12-11T00:00:00Z"):
    return CompletedProcess([], 0, json.dumps([
        name, "local", "local", suffix, mountpoint or f"/var/lib/docker/volumes/{name}/_data",
        options, created,
    ]))


class RestoreVolume(TestCase):
    def test_split_application_archive_refused_before_volume_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "source"
            staged = root / "staged"
            for d in (source, staged):
                d.mkdir(mode=0o700)
            (source / "state.json").write_bytes(b"application only")
            reg = source / "file-folders-enrolled-v1.json"
            reg.write_bytes(json.dumps(dict(store="fixture", owner="fixture", epoch="fixture",
                                            mediaRoot="/var/lib/happy-storage")).encode())
            for f in source.iterdir():
                f.chmod(0o600)
            archive = root / "app.tgz"
            subprocess.run(["tar", "--format=ustar", "-czf", str(archive), "-C", str(source), "."], check=True)
            archive.chmod(0o600)
            raw = archive.read_bytes()
            def docker(argv, **_):
                if argv[1:3] == ["image", "inspect"]:
                    return CompletedProcess([], 0, ID + "|10001:10001")
                if argv[1:3] == ["volume", "inspect"]:
                    return CompletedProcess([], 1, "")
                self.fail("single-volume restore wrote to Docker before refusing a split backup")
            probe = mock.Mock(side_effect=docker)
            with self.assertRaises(tool.stage_tool.FolderPairRequired):
                tool.restore(str(archive), hashlib.sha256(raw).hexdigest(), staged, ID, run=probe)
            self.assertEqual([c.args[0][1:3] for c in probe.call_args_list],
                             [["image", "inspect"], ["volume", "inspect"]])
            self.assertEqual(list(staged.iterdir()), [])
            self.assertEqual(archive.read_bytes(), raw)

    def test_restores_only_new_volume_and_checks_exact_readback(self):
        fake=mock.Mock()
        fake.side_effect=[
            CompletedProcess([],0,ID+"|10001:10001\n"),
            CompletedProcess([],1,""),
            CompletedProcess([],0,"happy-restore-"+"a"*32+"\n"),
            volume_observation("happy-restore-"+"a"*32, "a"*32),
            volume_observation("happy-restore-"+"a"*32, "a"*32),
        ]
        staged=Path("/private/staged")
        with mock.patch.object(tool.secrets,"token_hex",return_value="a"*32),mock.patch.object(tool,"stage_archive",return_value=(staged, {"state.json":("file",1,"x")})),mock.patch.object(tool,"send_archive") as send,mock.patch.object(tool,"verify_volume") as verify:
            self.assertEqual(tool.restore("example.tar.gz","0"*64,Path("/private"),ID,run=fake),"happy-restore-"+"a"*32)
        self.assertEqual(fake.call_args_list[0].args[0],["docker","image","inspect","--format","{{.Id}}|{{.Config.User}}",ID])
        volume=fake.call_args_list[2].args[0]
        self.assertEqual(volume,["docker","volume","create","--driver","local","--label","org.happy.restore-run="+"a"*32,"happy-restore-"+"a"*32])
        send.assert_called_once()
        verify.assert_called_once()
        self.assertEqual(send.call_args.args[0],staged)
        self.assertEqual(verify.call_args.args[0],staged)
        self.assertEqual(verify.call_args.args[2],send.call_args.args[2])
        self.assertEqual(send.call_args.args[1][:len(BASE)],BASE)
        self.assertIn("type=volume,source=happy-restore-"+"a"*32+",target=/var/lib/happy",send.call_args.args[1])
        self.assertIn("type=volume,source=happy-restore-"+"a"*32+",target=/var/lib/happy,readonly",verify.call_args.args[1])
    def test_failed_verification_retains_candidate_and_never_removes(self):
        suffix="a"*32
        name="happy-restore-"+suffix
        fake=mock.Mock(side_effect=[
            CompletedProcess([],0,ID+"|10001:10001\n"),
            CompletedProcess([],1,""),
            CompletedProcess([],0,name+"\n"),
            volume_observation(name, suffix),
        ])
        with mock.patch.object(tool.secrets,"token_hex",return_value=suffix),mock.patch.object(tool,"stage_archive",return_value=(Path("/private/staged"),{})),mock.patch.object(tool,"send_archive"),mock.patch.object(tool,"verify_volume",side_effect=ValueError):
            with self.assertRaises(tool.OutcomeUnknown) as e:
                tool.restore("bad.tar.gz","0"*64,Path("/private"),ID,run=fake)
        self.assertEqual(e.exception.volume,name)
        self.assertTrue(all("rm" not in call.args[0] for call in fake.call_args_list))
    def test_restore_refuses_nonplain_backend_before_copy_and_changed_cold_identity_after_readback(self):
        suffix = "a"*32
        name = "happy-restore-"+suffix
        staged = Path("/private/staged")
        for scenario in ("backend-options", "changed-creation", "changed-mountpoint"):
            with self.subTest(scenario=scenario):
                first = volume_observation(name, suffix, options={"type": "remote"}) if scenario == "backend-options" else volume_observation(name, suffix)
                after = volume_observation(name, suffix, created="2026-12-11T01:00:00Z") if scenario == "changed-creation" else volume_observation(name, suffix, mountpoint="/var/lib/docker/other-owned-data")
                replies = iter([
                    CompletedProcess([], 0, ID+"|10001:10001\n"), CompletedProcess([], 1, ""),
                    CompletedProcess([], 0, name+"\n"), first, after,
                ])
                def docker(argv, **_):
                    response = next(replies)
                    if argv[:4] == ["docker", "volume", "inspect", "--format"] and argv[4].startswith("{{.Name}}|"):
                        return CompletedProcess([], 0, name+"|"+suffix+"\n")
                    return response
                fake = mock.Mock(side_effect=docker)
                with (mock.patch.object(tool.secrets, "token_hex", return_value=suffix),
                      mock.patch.object(tool, "stage_archive", return_value=(staged, {})),
                      mock.patch.object(tool, "send_archive") as send,
                      mock.patch.object(tool, "verify_volume") as verify):
                    with self.assertRaises(tool.OutcomeUnknown) as failure:
                        tool.restore("owned.tar.gz", "0"*64, Path("/private"), ID, run=fake)
                self.assertEqual(failure.exception.volume, name)
                self.assertEqual(failure.exception.stage, staged)
                self.assertTrue(all("rm" not in call.args[0] for call in fake.call_args_list))
                if scenario == "backend-options":
                    send.assert_not_called()
                    verify.assert_not_called()
                else:
                    send.assert_called_once()
                    verify.assert_called_once()

    def test_native_gnu_archive_pipeline_rejects_drift_in_either_direction(self):
        with tempfile.TemporaryDirectory(prefix="happy-volume-payload-test-") as temporary:
            root = Path(temporary)
            source, target, copied = (root/n for n in ("source","private","mock-volume"))
            for d in (source,target,copied):d.mkdir(mode=0o700)
            state = source/"state.json"
            state.write_bytes(b"original cold application bytes\x00\xff")
            state.chmod(0o600)
            archive = root/"backup.tar.gz"
            subprocess.run(["tar","--format=gnu","-czf",str(archive),"-C",str(source),"."],check=True)
            archive.chmod(0o600)
            checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
            staged, expected=tool.stage_archive(str(archive),checksum,target)
            assert expected["state.json"][2]==hashlib.sha256(state.read_bytes()).hexdigest()
            extract=["tar","--no-same-owner","--no-same-permissions","--delay-directory-restore","-xzf","-","-C",str(copied)]
            readback=["tar","--format=gnu","-czf","-","-C",str(copied),"."]
            tool.send_archive(staged,extract,expected)
            tool.verify_volume(staged,readback,expected)
            copied_file = copied/"state.json"
            self.assertEqual(copied_file.read_bytes(),state.read_bytes())
            copied_file.write_bytes(b"wrong volume bytes")
            with self.assertRaises(ValueError): tool.verify_volume(staged,readback,expected)
            (staged/"state.json").write_bytes(b"wrong staged bytes")
            with self.assertRaises(ValueError): tool.send_archive(staged,extract,expected)
            self.assertEqual(copied_file.read_bytes(),b"wrong volume bytes")
    def test_prestart_volume_check_uses_only_the_verified_cold_bytes(self):
        volume = "happy-restore-" + "b" * 32
        with tempfile.TemporaryDirectory(prefix="happy-prestart-readback-") as temporary:
            root = Path(temporary)
            source, replica = root / "source", root / "replica"
            for folder in (source, replica):
                folder.mkdir(mode=0o700)
                file = folder / "state.json"
                file.write_bytes(b"private original cold state\x00\xff")
                file.chmod(0o600)
            archive = root / "backup.tar.gz"
            subprocess.run(["tar", "--format=gnu", "-czf", str(archive), "-C", str(source), "."], check=True)
            archive.chmod(0o600)
            checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
            def owned_readback(argv, **kwargs):
                self.assertEqual(argv[:len(BASE)], BASE)
                self.assertEqual(argv[argv.index("--mount") + 1],
                                 f"type=volume,source={volume},target=/var/lib/happy,readonly,volume-nocopy")
                self.assertEqual(argv[argv.index("--entrypoint") + 1:], [
                    "/bin/tar", ID, "--format=ustar", "-C", "/var/lib/happy", "-czf", "-", "."])
                return subprocess.Popen(["tar", "--format=ustar", "-C", str(replica), "-czf", "-", "."], **kwargs)
            shim = mock.Mock(side_effect=owned_readback)
            def check(selected=archive, expect=checksum):
                tool.recheck_restored_volume(str(selected), expect, ID, volume, env=os.environ, start=shim)
            check()
            shim.assert_called_once()
            for data in (b"private original cold state\x00\xfe", b""):
                (replica / "state.json").write_bytes(data)
                with self.assertRaises(ValueError):
                    check()
            shim.reset_mock()
            with self.assertRaises(ValueError):
                check(expect="0" * 64)
            alias = root / "alias.tar.gz"
            alias.symlink_to(archive)
            with self.assertRaises(ValueError):
                check(selected=alias)
            shim.assert_not_called()
            self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), checksum)

    def test_prestart_readback_rejects_excessive_or_timed_out_stream(self):
        cases = [
            ("import sys; sys.stdout.buffer.write(b'x' * 17)", 16, 3),
            ("import time; time.sleep(5)", 16, 0.02),
        ]
        for snippet, cap, timeout in cases:
            with self.subTest(snippet=snippet):
                output = io.BytesIO()
                with self.assertRaises(ValueError):
                    tool.copy_bounded_readback([sys.executable, "-c", snippet], os.environ,
                                               output, cap, subprocess.Popen, timeout=timeout)
                self.assertLessEqual(len(output.getvalue()), cap)
    def test_first_restore_readback_caps_staging_before_archive_validation(self):
        # A real owned child emits more raw readback bytes than the approved
        # empty inventory allows. Check persisted size, not just final refusal.
        with tempfile.TemporaryDirectory(prefix="happy-readback-cap-") as directory:
            stage = Path(directory) / "staged"
            stage.mkdir()
            open_snapshot = tempfile.TemporaryFile
            observed_fds = []

            def observe_snapshot(*args, **kwargs):
                stream = open_snapshot(*args, **kwargs)
                held = os.dup(stream.fileno())
                observed_fds.append(held)
                self.addCleanup(os.close, held)
                return stream

            with (mock.patch.object(tool.tempfile, "TemporaryFile", side_effect=observe_snapshot),
                  mock.patch.object(tool.verifier, "CHUNK_BYTES", 16)):
                with self.assertRaises((ValueError, tool.zlib.error)):
                    tool.verify_volume(stage, [sys.executable, "-c",
                                               "import sys; sys.stdout.buffer.write(b'x' * 128)"], {})
            self.assertEqual(len(observed_fds), 1)
            self.assertLessEqual(os.fstat(observed_fds[0]).st_size, 16)

    def test_bad_image_or_existing_volume_does_not_restore(self):
        run=mock.Mock(return_value=CompletedProcess([],0,ID+"|0:0\n"))
        with mock.patch.object(tool,"stage_archive") as stage:
            with self.assertRaises(ValueError):tool.restore("x","0"*64,Path("/private"),ID,run=run)
            stage.assert_not_called()
        with mock.patch.object(tool.secrets,"token_hex",return_value="b"*32),mock.patch.object(tool,"stage_archive") as stage:
            run=mock.Mock(side_effect=[CompletedProcess([],0,ID+"|10001:10001\n"),CompletedProcess([],0,"would exist")])
            with self.assertRaises(ValueError):tool.restore("x","0"*64,Path("/private"),ID,run=run)
            stage.assert_not_called()
if __name__=="__main__":main()
