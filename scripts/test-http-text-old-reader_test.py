import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("old_reader", Path(__file__).with_name("test-http-text-old-reader.py"))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

class OldReaderSafety(unittest.TestCase):
    def archive(self, root, commit, extra=None):
        path = root / "source.tar"
        with tarfile.open(path, "w", format=tarfile.PAX_FORMAT, pax_headers={"comment": commit}) as out:
            for name in ["go.mod", "internal/core/store.go"] + ([extra] if extra else []):
                member = tarfile.TarInfo(name)
                data = b"source unchanged\n"
                member.size = len(data)
                member.mode = 0o644
                out.addfile(member, io.BytesIO(data))
        return path
    def test_exact_commit_and_preserved_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);archive=self.archive(root,runner.ORIGINAL);before=runner.digest(archive)
            runner.extract_original(archive,root/"copy")
            self.assertEqual((root/"copy/internal/core/store.go").read_bytes(),b"source unchanged\n")
            self.assertEqual(runner.digest(archive),before)
    def test_wrong_identity_rejected_before_extraction(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);archive=self.archive(root,"current-branch")
            with self.assertRaises(ValueError):runner.extract_original(archive,root/"copy")
            self.assertFalse((root/"copy").exists())
    def test_path_escape_rejected_without_writing(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);archive=self.archive(root,runner.ORIGINAL,"../outside")
            with self.assertRaises(ValueError):runner.extract_original(archive,root/"copy")
            self.assertFalse((root/"copy").exists());self.assertFalse((root/"outside").exists())
    def test_manifest_detects_companion_changes_and_rejects_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);(root/"state.json").write_bytes(b"state");(root/"companion").mkdir();(root/"companion/index").write_bytes(b"original")
            before=runner.manifest(root);(root/"companion/index").write_bytes(b"changed")
            self.assertNotEqual(runner.manifest(root),before)
            (root/"link").symlink_to(root/"state.json")
            with self.assertRaises(ValueError):runner.manifest(root)

if __name__ == "__main__":unittest.main()
