#!/usr/bin/env python3
"""Check unapproved DSM and fnOS inputs from matched offline CI artifacts."""
import argparse
import base64
import gzip
import io
import json
import os
from pathlib import Path
import runpy
import stat
import struct
import tarfile
import tempfile
import zlib

HERE = Path(__file__).resolve().parent
builder = runpy.run_path(str(HERE/"build-release-nas.py"))
release = runpy.run_path(str(HERE/"release-downloads.py"))
stage = runpy.run_path(str(builder["NATIVE"]/"synology/prepare-stage.py"))
native, spk, icons, dsm = builder["native"], stage["SPK"], builder["ICON_SIZES"], builder["DSM"]
need, parse = spk.need, native["parse_closed_json"]


def verify_archive(raw, arch, source, binary):
    # No extraction, no execution, and no producer path lookups.
    seen, manifest = set(), None
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        bounded = spk.Expanded(stream)
        with tarfile.open(fileobj=bounded, mode="r|") as archive:
            for member in archive:
                need(len(seen) < 1024 and member.name not in seen and member.isreg()
                     and not member.issparse() and not member.pax_headers, "unexpected native archive entry")
                seen.add(member.name)
                if member.name == "manifest.json":
                    need(0 < member.size <= 256 << 10, "native manifest too large")
                    with archive.extractfile(member) as file:
                        manifest = parse(file.read())
                if member.name == "happy":
                    need(member.mode == 0o755 and 64 <= member.size <= 64 << 20, "invalid native product")
                    with archive.extractfile(member) as file:
                        data = file.read()
                    need(data[:7] == b"\x7fELF\x02\x01\x01" and len(data) == member.size
                         and struct.unpack_from("<HHI", data, 16) == (2, spk.MACHINES[arch], 1)
                         and struct.unpack_from("<H", data, 52)[0] == 64
                         and spk.pinned(data) == binary, "wrong native product or architecture")
                    spk.META.check_loadable_entry(data[:64], len(data), lambda n, pos: data[pos:pos+n])
        while block := bounded.read(65536):
            need(not block.strip(b"\0"), "unexpected native archive tail")
    need("happy" in seen and manifest and manifest["format"] == "happy-native-linux-v1"
         and manifest["os"] == "linux" and manifest["arch"] == arch
         and all(manifest[k] == source[k] for k in ("sourceCommit", "sourceTree"))
         and [m["sha256"] for m in manifest["files"] if m["path"] == "happy"] == [binary],
         "native archive source, platform or product differs")
    if arch == "amd64":
        # Reuse the fnOS producer on the same bytes, without extracting or
        # invoking fnpack. An ELF alone cannot establish ABI or notice parity.
        project = runpy.run_path(str(builder["NATIVE"]/"fnos/stage-project.py"))
        tree, members, epoch = project["project_native"](raw, source["sourceCommit"])
        need(tree == source["sourceTree"] and members["app/bin/happy"][0] == data
             and type(source["sourceDateEpoch"]) is int and epoch == source["sourceDateEpoch"],
             "fnOS native inputs differ from checkout")
    return data


def write(path, raw):
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(raw)


def formal_dsm_target(args):
    tag = getattr(args, "dsm_release_tag", None)
    serial = getattr(args, "dsm_release_build", None)
    if tag is None and serial is None:
        return None
    need(isinstance(tag, str) and type(serial) is int and 0 < serial < 2**31,
         "formal DSM preparation needs both target tag and build number")
    version = release["numeric"](tag)
    return tag, serial, f"{version}-{serial}"


def reconstruct_dsm(binary, prior, version, icons_dir, work, *, readback):
    # Keep source, architecture, reviewed ELF and icons. Regenerate INFO and
    # every callback for the new version; do not relabel an old approval.
    proposal = dict(prior, version=version)
    content = stage["generated_content"](binary, proposal, icons_dir, stage_readback=readback)
    proposal["files"] = {name: spk.pinned(data) for name, (_, data) in content.items()}
    name = f'Happy-{version}-{proposal["dsmArch"]}.spk'
    scratch = work/name
    pin = spk.assemble(scratch, content, expected=spk.envelope_digest(content))
    observed = spk.read_pinned_archive(scratch, pin, generated=True)
    need(observed == content, "formal DSM assembly does not reproduce the reviewed members")
    spk.validate_stage(observed, proposal)
    versioned, lifecycle = spk.predecessor_lifecycle(observed, proposal)
    need(versioned, "formal DSM callbacks must bind the target version")
    spk.validate_payload(observed["package.tgz"][1], proposal, generated_lifecycle=lifecycle,
                         current_maintenance=stage["current_maintenance_pins"]())
    scratch.unlink()
    return proposal, dict(name=name, sha256=pin)


def review(args):
    tag, output = args.version, args.output
    version = release["numeric"](tag)
    formal = formal_dsm_target(args)
    readback = getattr(args, "stage_readback", False)
    formal_readback = getattr(args, "dsm_release_stage_readback", 0)
    need(formal_readback in (0, 1) and (not formal_readback or (formal is not None and not readback)),
         "use --dsm-release-stage-readback once, with a formal target and a standard preview")
    source = native["source_identity"]()
    for path in (args.desktop, args.nas, output.parent):
        need(path.is_absolute() and path.resolve(strict=True) == path and path.is_dir()
             and path.stat().st_uid == os.geteuid() and not path.stat().st_mode & 0o022,
             "expected canonical private input and output directories")
    need(output.name not in ("", ".", "..") and not os.path.lexists(output)
         and stat.S_IMODE(output.parent.stat().st_mode) == 0o700
         and not output.is_relative_to(builder["ROOT"])
         and not any(output.is_relative_to(p) for p in (args.desktop, args.nas)), "choose a new private output")
    observed = {}

    def read(path, limit=4 << 20):
        data, observed[path] = spk.META.read_bounded(None, path, maximum=limit)
        return data

    status = parse(read(args.nas/"nas-status.json"))
    desktop = parse(read(args.desktop/"desktop.json"))
    products = desktop["products"]
    serial = status["dsmBuild"]
    need(status["format"] == "happy-nas-release-v1" and status["version"] == desktop["version"] == tag
         and status["source"] == desktop["sourceCommit"] == source["sourceCommit"]
         and status["tree"] == desktop["sourceTree"] == source["sourceTree"]
         and status["binaries"] == products and set(products) == set(dsm) and len(set(products.values())) == 2
         and type(serial) is int and 0 < serial < 2**31, "NAS and desktop identity mismatch")
    proposals = status["reviews"]
    need(set(proposals["dsm"]) == set(dsm) and set(status["reviewPNGs"]) == set(icons),
         "expected both DSM proposals and exactly four preview PNGs")
    result = dict(version=tag, source=status["source"], dsmBuild=serial, dsm={})
    if formal is not None:
        need(status.get("state") in ("blocked", "preview") and status.get("signed") is False,
             "formal DSM preparation starts from an unsigned build preview")
        result.update(version=formal[0], dsmBuild=formal[1], preparedFromPreview=tag, candidateSPKs={})
    if readback:
        need(status.get("dsmReadback") == builder["DSM_READBACK"], "expected an explicit read-only DSM preview")
    else:
        need("dsmReadback" not in status, "explicit --stage-readback required for this profile")
    if readback or formal_readback:
        result["dsmReadback"] = builder["DSM_READBACK"]
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        pending = Path(tmp)/"review"
        pending.mkdir(mode=0o700)
        image_pins = {}
        for name, size in icons.items():
            text = status["reviewPNGs"][name]
            need(type(text) is str and 0 < len(text) <= 4*((builder["ICON_LIMIT"]+2)//3), "oversized preview")
            data = base64.b64decode(text, validate=True)
            need(len(data) <= builder["ICON_LIMIT"], "oversized PNG")
            builder["PNG"]["validate"](data, size)
            image_pins[name] = spk.pinned(data)
            write(pending/name, data)
        need(image_pins["ICON_256.PNG"] == image_pins["PACKAGE_ICON_256.PNG"], "256px icons differ")
        for arch, target in dsm.items():
            name = f"happy-native-{tag}-linux-{arch}.tar.gz"
            raw = read(args.desktop/name, 128 << 20)
            need(spk.pinned(raw) == desktop["files"][name], "native archive digest differs")
            binary = verify_archive(raw, arch, source, products[arch])
            del raw
            item = proposals["dsm"][arch]
            path = pending/(arch+"-review.json")
            incoming = Path(tmp)/(arch+"-preview-review.json") if formal is not None else path
            write(incoming, stage["encode"](item["proposal"]))
            doc = spk.review_input(incoming, item["sha256"])
            need(doc["version"] == f"{version}-{serial}" and doc["minimumDSM"] == "7.0-40314"
                 and doc["revision"] == status["source"] and doc["tree"] == status["tree"]
                 and doc["elfArch"] == arch and doc["dsmArch"] == target and doc["binarySHA256"] == products[arch]
                 and all(doc["files"][key] == image_pins[key] for key in spk.ICONS), "DSM review mismatch")
            # Rebuild all members for both profiles. A self-consistent preview
            # digest alone does not prove the installed setup tools or hooks.
            content = stage["generated_content"](binary, doc, pending, stage_readback=readback)
            need({name: spk.pinned(raw) for name, (_, raw) in content.items()} == doc["files"],
                 "DSM proposal differs from the selected stock package")
            del content
            if formal is None:
                result["dsm"][arch] = item["sha256"]
            else:
                aimed, evidence = reconstruct_dsm(binary, doc, formal[2], pending,
                                                  Path(tmp), readback=readback or bool(formal_readback))
                raw_review = stage["encode"](aimed)
                write(path, raw_review)
                result["dsm"][arch] = spk.pinned(raw_review)
                result["candidateSPKs"][arch] = evidence
            del binary
        fnos = dict(small=image_pins["ICON.PNG"], large=image_pins["ICON_256.PNG"],
                    archive=desktop["files"][f"happy-native-{tag}-linux-amd64.tar.gz"])
        need(proposals["fnos"] == fnos, "fnOS review inputs differ")
        if formal is None:
            result["fnos"] = fnos
            # A matching archive and artwork do not cover the packaged controls
            # or notice roster. Rebuild from the reviewed inputs, never from
            # paths in the supplied lock. Do not invoke fnpack or grant approval.
            staged = Path(tmp)/"fnos"
            builder["FNOS"]["project"]["stage"](
                args.desktop/f"happy-native-{tag}-linux-amd64.tar.gz", fnos["archive"],
                source["sourceCommit"], version, pending, fnos["small"], fnos["large"],
                staged, expected_epoch=source["sourceDateEpoch"])
            lock = staged/"Happy.lock.json"
            expected = builder["fnos_review_project"](lock, source, version, fnos, products["amd64"])
            raw_lock = base64.b64decode(expected["lockBase64"], validate=True)
            artifacts = status.get("artifacts")
            blocked = status.get("blocked")
            need(type(artifacts) is dict and type(blocked) is dict, "missing fnOS project profile")
            package = {"Happy.lock.json", "fnos.json", f"Happy-{version}-x86-unsigned.fpk"}
            if "fnos" in blocked:
                need(not package.intersection(artifacts) and status.get("fnosReviewProject") == expected,
                     "fnOS project differs from reconstructed input")
            else:
                need("fnosReviewProject" not in status and package <= artifacts.keys()
                     and artifacts["Happy.lock.json"] == expected["lockSHA256"]
                     and read(args.nas/"Happy.lock.json", 256 << 10) == raw_lock,
                     "fnOS project requires the matching packaged lock")
            write(pending/"Happy.lock.json", raw_lock)
        need(native["source_identity"]() == source and
             all(path.resolve(strict=True) == path and spk.META.stamp(path.lstat()) == original
                 for path, original in observed.items()), "source or inputs replaced during review")
        stage["publish"](pending, output)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--version", required=True, help="exact label of the downloaded preview")
    parser.add_argument("--dsm-release-tag", help="separate formal target tag for unapproved DSM preparation")
    parser.add_argument("--dsm-release-build", type=int, help="explicit formal DSM build number")
    parser.add_argument("--stage-readback", action="store_true",
                        help="require a preview that already contains both readback-enabled payloads")
    parser.add_argument("--dsm-release-stage-readback", action="count", default=0,
                        help="rebuild the explicit formal DSM target with readback tools from a standard preview")
    for role in ("nas", "desktop", "output"):
        parser.add_argument("--"+role, required=True, type=Path)
    try:
        print(json.dumps({"unapproved": review(parser.parse_args())}, indent=2))
    except (OSError, ValueError, KeyError, TypeError, EOFError, tarfile.TarError, zlib.error) as exc:
        parser.exit(1, f"NAS review refused: {exc}\n")
