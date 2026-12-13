"""Only offline files. The native test reader answers the sealed catalog call."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import patch

import test_start_review as reviews


class ReviewedMedia(unittest.TestCase):
    def setUp(self):
        old = reviews.StartReview()
        old.setUp()
        self.addCleanup(old.doCleanups)
        native = runpy.run_path(str(reviews.TOOL.parents[3]/"scripts/test-native-folder-copy.py"))["NativeCopy"]()
        native.setUp()
        self.addCleanup(native.doCleanups)
        self.native = native
        native.original = old.paths[2]
        native.marker["mediaRoot"] = native.original
        native.save_marker()
        digest = reviews.fixture.digest
        product = digest(native.reader.read_bytes())
        for name in (old.review, old.marker):
            raw = name.read_bytes()
            changed = raw.replace(b"c"*64, product.encode())
            old.common[old.common.index(digest(raw))] = digest(changed)
            name.write_bytes(changed)
        handoff = old.approved_pair()
        old.render(handoff)
        self.owner = old.out/"owner.json"
        self.actor = old.out/"actor.json"
        self.parent = native.box/"destination"
        self.parent.mkdir(0o700)
        meta = self.parent.stat()
        self.argv = ["stage-media", *old.common, "--owner-review", str(self.owner),
                     "--owner-review-sha256", digest(self.owner.read_bytes()),
                     "--actor-review", str(self.actor), "--actor-review-sha256", digest(self.actor.read_bytes()),
                     "--copy", str(native.root), "--reader", str(native.reader), "--reader-sha256", product,
                     "--media-sha256", digest(native.archive.read_bytes()),
                     "--registration-sha256", digest(native.registration.read_bytes()),
                     "--private-parent", str(self.parent), "--private-parent-id", f"{meta.st_dev}:{meta.st_ino}"]
        self.run_tool = old.render

    def test_exact_reviewed_media_without_original_package_or_app(self):
        original = Path.stat
        def offline(path, *args, **kwargs):
            self.assertNotIn(str(path).split("/")[1:2], [["package"], ["app"], ["用户&文件"]])
            return original(path, *args, **kwargs)
        with patch.object(Path, "stat", offline):
            receipt = json.loads(self.run_tool(self.argv))
        self.assertEqual(receipt["status"], "offline_media_staged")
        self.assertEqual(receipt["files"], 1)
        directory = self.parent/"staged-media"
        store = directory/"private-files-v1"
        self.assertEqual(set(directory.iterdir()), {store})
        self.assertEqual(set(store.iterdir()), {store/"index.json", store/self.native.blob})
        self.assertEqual((store/self.native.blob).read_bytes(), self.native.content)
        self.native.check(True, staged_media=str(directory), staged_media_id=receipt["stagedMediaId"])
        with self.assertRaises(ValueError):
            self.run_tool(self.argv)

    def test_cannot_substitute_review_roots_reader_or_archive(self):
        for key, value in (("tree", "f"*40), ("app", "/other"), ("copy", "/app/archive"),
                           ("user-files", "/elsewhere"), ("private-parent", "/package/Happy/export"),
                           ("private-parent-id", "1:2"), ("reader", "/package/Happy/bin/happy"),
                           *((x+"-sha256", "f"*64) for x in ("actor-review","owner-review","reader",
                                                            "registration","media","observation","project-review"))):
            args = self.argv.copy()
            args[args.index("--"+key)+1] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.run_tool(args)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            self.run_tool(self.argv+["--original-media-root", "/wrong"])
        self.native.run_reader.assert_not_called()
        self.assertFalse(list(self.parent.iterdir()))

    def test_differently_registered_copy_or_mixed_handoff_is_not_accepted(self):
        self.native.marker.update(mediaRoot="/elsewhere")
        self.native.save_marker()
        key = self.argv.index("--registration-sha256")+1
        self.argv[key] = reviews.fixture.digest(self.native.registration.read_bytes())
        with self.assertRaises(ValueError):
            self.run_tool(self.argv)
        self.native.marker.update(mediaRoot=self.native.original)
        self.native.save_marker()
        self.argv[key] = reviews.fixture.digest(self.native.registration.read_bytes())
        self.actor.write_bytes(self.actor.read_bytes().replace(b'"uid":123', b'"uid":789'))
        self.argv[self.argv.index("--actor-review-sha256")+1] = reviews.fixture.digest(self.actor.read_bytes())
        with self.assertRaises(ValueError):
            self.run_tool(self.argv)
        self.native.run_reader.assert_not_called()
        self.assertFalse(list(self.parent.iterdir()))

    def test_same_bytes_replacement_before_publication_blocks_handoff(self):
        def switched(*args, **kwargs):
            response = self.native.respond(*args, **kwargs)
            if self.native.run_reader.call_count == 2:
                held = self.actor.rename(self.parent.parent/"old-actor")
                self.actor.write_bytes(held.read_bytes())
                self.actor.chmod(0o600)
            return response
        self.native.run_reader.side_effect = switched
        with self.assertRaises(ValueError):
            self.run_tool(self.argv)
        self.assertEqual(self.native.run_reader.call_count, 2)
        self.assertFalse((self.parent/"staged-media").exists())

    def test_lost_review_after_rename_cannot_confirm_or_erase_the_result(self):
        def interrupted(*args, **kwargs):
            response = self.native.respond(*args, **kwargs)
            if self.native.run_reader.call_count == 3:
                self.owner.chmod(0o644)
            return response
        self.native.run_reader.side_effect = interrupted
        with self.assertRaises(ValueError):
            self.run_tool(self.argv)
        self.assertEqual(self.native.run_reader.call_count, 3)
        copied = self.parent/"staged-media/private-files-v1"/self.native.blob
        self.assertEqual(copied.read_bytes(), self.native.content)
