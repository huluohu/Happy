"""Exercise the one-package entry points without invoking a signer or touching a feed."""
import contextlib
import importlib.util
import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

script = Path(__file__).resolve().parents[1] / "build-signed-ipk-feed.py"
spec = importlib.util.spec_from_file_location("signed_ipk", script)
ipk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ipk)


class SignedInputs(unittest.TestCase):
    def invoke(self, module, mode, args, *, refuse=False):
        argv = [module.__file__, *([mode] if mode else []), *args]
        with patch.object(sys, "argv", argv), contextlib.redirect_stderr(io.StringIO()), \
             contextlib.redirect_stdout(io.StringIO()), \
             patch.object(module, "verify" if mode else "build", return_value={}) as dispatch:
            if refuse:
                with self.assertRaises(SystemExit) as error:
                    module.main()
                self.assertEqual(error.exception.code, 2)
                dispatch.assert_not_called()
                return
            module.main()
            dispatch.assert_called_once()
            return dispatch.call_args

    def test_one_selection_for_build_and_feed_readback(self):
        build = dict(binary="/bin-fixture", sha256="a" * 64, version="1.0.0-r0", output="/result",
                     **{"imagebuilder-host": "/host", "signing-key": "/private", "public-key": "/public"})
        feed = {"imagebuilder-host": "/host", "feed": "/feed", "public-key": "/public", "public-key-sha256": "b" * 64}
        retained = dict(feed, ipk="/prior.ipk", version="1.0.0-r0", **{"ipk-sha256": "c" * 64, "binary-sha256": "a" * 64})
        for module, mode, fields in ((ipk.APK, "", build), (ipk, "", build), (ipk, "--verify", feed),
                                     (ipk, "--verify-retained-ipk", retained),
                                     (ipk, "--restore-retained-feed", dict(retained, output="/new"))):
            args = ["--" + name + "=" + value for name, value in fields.items()]
            for target in (None, "linux-amd64", "linux-arm64"):
                call = self.invoke(module, mode, args + (["--target", target] if target else []))
                self.assertEqual(call.kwargs["target"] if mode else call.args[-1], target or "linux-amd64")
                if not mode:
                    self.assertEqual(call.args[:-1], (Path("/bin-fixture"), "a" * 64, "1.0.0-r0", Path("/host"),
                                                      Path("/private"), Path("/public"), Path("/result")))
            for name, value in dict(fields, target="linux-arm64").items():
                with self.subTest(entry=module.__file__, mode=mode, field=name):
                    extra = ["--target=linux-amd64"] if name == "target" else []
                    self.invoke(module, mode, args + extra + ["--" + name, value], refuse=True)
            if module is ipk.APK:
                with self.subTest(abbreviated="target"):
                    self.invoke(module, mode, args + ["--targ=linux-arm64"], refuse=True)
