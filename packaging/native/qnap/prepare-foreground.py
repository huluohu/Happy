#!/usr/bin/env python3
"""Stage a private, unapproved manual QNAP foreground directory, never a QPKG.

Run from the clean Linux build checkout. Verify the separate foreground.json
independently, then use prepare-start-review.py check-foreground on the
received Happy directory. For owner, actor and handoff explicitly pass
--project-kind foreground. Only an approved constrained non-root operator
may use bin/happy-qnap-owned-start --supervise-local-as with that pair.
No App Center service, installer, startup, stop or uninstall is generated.
"""
import argparse
from contextlib import ExitStack
import importlib.util
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("native_pair", HERE/"prepare-native-pair.py")
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
review = runpy.run_path(str(HERE/"prepare-start-review.py"))


def write(path, raw, mode):
    with path.open("xb") as f:
        if f.write(raw) != len(raw):
            raise OSError("short foreground write")
        os.fchmod(f.fileno(), mode)


def stage(args):
    qdk, native, need = pair.qdk, pair.native, pair.need
    qdk.output_path(args.output)
    need(os.geteuid() != 0 and not args.output.is_relative_to(pair.ROOT)
         and qdk.match(qdk.HASH, args.product_sha256), "private output and approved binary required")
    native.package_request([args.native_version])
    arch = pair.TARGETS[args.target]
    source = native.source_identity()
    with ExitStack() as stack:
        local = pair.LocalProducts(native, pair.ROOT, stack)
        product = local.product(args.native_version, arch, source)
        need(product["sha256"] == args.product_sha256, "unapproved product")
        with tempfile.TemporaryDirectory(dir=args.output.parent, prefix=".happy-foreground-") as tmp:
            ready = Path(tmp)/"proposal"
            root = ready/"Happy"
            for path in (ready, root, root/"bin", root/"share"):
                path.mkdir(mode=0o700)
            program = root/"bin/happy"
            helper = root/"bin"/qdk.ACTOR_HELPER
            write(program, qdk.read_regular(Path(product["path"]), None, qdk.LIMITS["happy"]), 0o755)
            need(native.digest(program) == args.product_sha256, "product changed during staging")
            pair.helper(helper, arch, source)
            helper.chmod(0o755)
            actor = dict(path=str(helper), sha256=native.digest(helper), goVersion=product["goVersion"])
            pair.verify_helper(helper, arch, source, native.read_go_metadata, actor["sha256"])
            notices = pair.tracked_blob(source, pair.NOTICE, qdk.LIMITS[pair.NOTICE], "notices")
            notices = pair.reviewed_notices(source, notices, dict(product, path=str(program)), actor)
            write(root/"share"/pair.NOTICE, notices, 0o644)
            project = dict(format=review["FOREGROUND"], revision=source["sourceCommit"],
                           tree=source["sourceTree"], qdkArch=args.target, storage=qdk.STORAGE,
                           productRecordSHA256=product["verificationSHA256"],
                           files={"happy":args.product_sha256, qdk.ACTOR_HELPER:actor["sha256"],
                                  pair.NOTICE:qdk.digest(notices)})
            marker = qdk.source_marker(project)
            write(root/"share/source.json", marker, 0o644)
            project["files"]["source.json"] = qdk.digest(marker)
            raw = native.json_bytes(project)
            write(ready/"foreground.json", raw, 0o600)
            pin = qdk.digest(raw)

            roster = {"Happy", "foreground.json"}
            if args.with_start_tools:
                roster.add("workstation")
                verify_tools = pair.stage_start_tools(ready/"workstation", source)

            def verify(folder):
                need({p.name for p in folder.iterdir()} == roster,
                     "unexpected foreground roster")
                review["check_foreground"](folder/"Happy", folder/"foreground.json", pin, args.target)
                if args.with_start_tools:
                    verify_tools(folder/"workstation")
                local.check()

            need(native.source_identity() == source, "source changed during staging")
            verify(ready)
            pair.publish_pair(ready, args.output)
            verify(args.output)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("native-version", "product-sha256"):
        parser.add_argument("--"+name, required=True, action=pair.Once)
    parser.add_argument("--target", required=True, choices=sorted(pair.TARGETS), action=pair.Once)
    parser.add_argument("--output", required=True, type=Path, action=pair.Once)
    parser.add_argument("--with-start-tools", action=pair.Once, nargs=0, default=False,
                        help="stage separate offline review scripts and guides; verify against trusted source before use")
    args = parser.parse_args(argv)
    try:
        stage(args)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, RuntimeError, subprocess.SubprocessError):
        parser.exit(1, "Foreground preparation not confirmed; do not launch or overwrite any output.\n")
    print("Unapproved foreground directory only. Review foreground.json independently. No QPKG or service.")


if __name__ == "__main__":
    main()
