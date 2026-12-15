"""Review only a saved Happy 24.10.8 split HTTPS upgrade; never operate on a router."""
import argparse
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ipk = runpy.run_path(str(HERE/"build-signed-ipk-feed.py"))
stage = ipk["STAGE"]
feed = runpy.run_path(str(HERE/"release-feed.py"))
require = feed["require"]
sha = feed["sha256"]
# OpenWrt 24.10.8 ImageBuilder, staging_dir/host. The operator must still
# independently verify the whole toolchain including loader and libraries.
HOST = {"x86_64": "07561a0bd46ee89d23dec0a2a655c9cdbf9ae165aeec9cd59c2954c8094b8c4f",
        "aarch64_generic": "28e4b1cd99c6f88b25121d011c89d53f14f0412f3461b7df013403fdb23e9613"}


def projection(data, arch, old):
    """Do not import foreign paths, sources or commands into the temporary root."""
    need = {"happy", *stage.RUNTIME_DEPENDS}
    entries = {}
    require(data.endswith(b"\n") and not re.search(rb"[\x00\r]", data), "invalid status bytes")
    for paragraph in data.decode().rstrip("\n").split("\n\n"):
        lines = paragraph.split("\n")
        require(re.fullmatch(r"Package: [A-Za-z0-9+._-]+", lines[0]) and
                not any(re.match(r"\s*package\s*:", s, re.I) for s in lines[1:]), "ambiguous package")
        name = lines[0][9:]
        if name.lower() not in need:
            continue
        require(name in need and name not in entries, "duplicate installed record")
        fields = {}
        for i, line in enumerate(lines[1:], 1):
            key = line.partition(":")[0].strip().lower()
            if key not in {"status", "architecture", "version", "conffiles"}:
                continue
            require(key not in fields and line.startswith(key.capitalize()+":"), "ambiguous field")
            fields[key] = line.partition(":")[2]
            if key == "conffiles" and name == "happy":
                require(line == "Conffiles:" and i+1 < len(lines) and
                        re.fullmatch(r" /etc/config/happy [0-9a-f]{64}", lines[i+1]) and
                        (i+2 == len(lines) or not lines[i+2][:1].isspace()), "missing sole UCI conffile")
                fields[key] = lines[i+1]
        require(fields.get("status") in (" install ok installed", " install user installed")
                and fields.get("architecture") in (" "+arch, " all")
                and re.fullmatch(r" [A-Za-z0-9+.:_~-]{1,128}", fields.get("version", "")),
                "unsupported installed state")
        entry = (lines[0]+"\nVersion:"+fields["version"]+"\nArchitecture:"+fields["architecture"]+
                 "\nStatus:"+fields["status"]+"\n")
        if name == "happy":
            require(fields["version"] == " "+old and fields["architecture"] == " "+arch
                    and "conffiles" in fields, "wrong prior version, architecture or UCI")
            entry += "Conffiles:\n"+fields["conffiles"]+"\n"
        entries[name] = entry+"\n"
    require(entries.keys() == need, "incomplete installed dependencies")
    return "".join(entries.values()).encode()


def check_plan(output, errors, code, old, new, url):
    require(code == 0 and not errors and output == (
        f"Upgrading happy on root from {old} to {new}...\nDownloading {url}\n").encode(),
        "not a clean, single Happy upgrade")


def snapshot(root):
    files = {}
    for path in root.rglob("*"):
        info = path.lstat()
        if stat.S_ISDIR(info.st_mode):
            continue
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "unexpected temporary entry")
        data = stage.read_input(path, 16 << 20) if info.st_size else b""
        files[path] = (stage.input_stamp(info), sha(data))
    return files


def review(a, tmp):
    arch = ipk["opkg_arch"](a.target)
    version = ipk["APK"].VERSION
    require(version.fullmatch(a.old_version) and version.fullmatch(a.version), "invalid version")
    observed = []

    def read(path, limit, pin=None):
        require(path.is_absolute() and path.resolve(strict=True) == path and path.lstat().st_nlink == 1,
                "canonical independent file required")
        raw = stage.read_input(path, limit, observed=observed)
        require(pin is None or sha(raw) == pin, "input differs from approval")
        return raw

    host = a.imagebuilder_host
    usign = ipk["host_usign"](host)
    opkg = host/"bin/opkg"
    read(usign, 4096, "61c6bfd8f53bfad242b6d70c2ce5d28d84827cde6d980cc9ead874b3afeb480f")
    read(host/"bin/.usign.bin", 1 << 20, "aae0c519aadea9564bcb6bacedebd332d9170ba57fe5b4928e8aaa9b8dda8f88")
    read(host/"bin/.opkg.bin", 1 << 20, HOST[arch])
    read(opkg, 4096, "df939d1b5e22cfaedeb3b037b6a1c0af9b66d5d27791a064ef7ab43e0575ea34")
    read(a.opkg_key, 4096, "b61e53030d1f8a92d5ba05db47cf380a35c6e4de08ab15bebd94d3037581775f")
    require(ipk["APK"].TOOL_PATH.fullmatch(str(a.opkg_key)) and os.access(a.opkg_key, os.X_OK)
            and ipk["APK"].TOOL_PATH.fullmatch(str(tmp)), "unsupported helper or staging path")
    status = projection(read(a.status, 16 << 20, a.status_sha256), arch, a.old_version)
    config = read(a.config, 1024, a.config_sha256)
    env = dict(PATH="/usr/bin:/bin", HOME=str(tmp), TMPDIR=str(tmp), LC_ALL="C")
    disabled = subprocess.run([sys.executable, "-IBS", HERE/"prepare-disabled-restore.py",
                               "--backup-sha256", a.config_sha256, "--approved-port", a.approved_port,
                               "--approved-app-uuid", a.approved_app_uuid,
                               "--approved-files-uuid", a.approved_files_uuid],
                              input=config, env=env, capture_output=True, timeout=10, check=True)
    require(not disabled.stderr and disabled.stdout ==
            config.replace(b"\toption enabled '1'\n", b"\toption enabled '0'\n"), "unconfirmed disabled copy")

    public = read(a.public_key, 4096, a.public_key_sha256)
    key_id = feed["usign_key_id"](public)
    keys = tmp/"keys"
    keys.mkdir()
    key = keys/key_id
    key.write_bytes(public)
    source = tmp/"feed"
    source.mkdir()
    filename = f"happy_{a.version}_{arch}.ipk"
    for name, limit, digest in ((filename, 80 << 20, a.ipk_sha256), ("Packages.gz", 16384, None),
                                ("Packages.sig", 4096, None)):
        (source/name).write_bytes(read(a.feed/name, limit, digest))
    checked = ipk["verify"](source, host, key, a.public_key_sha256, target=a.target)
    require(checked["package"] == filename and checked["packageSha256"] == a.ipk_sha256 and
            checked["binarySha256"] == a.binary_sha256, "wrong candidate")

    # The verified copy, not a mutable caller URL, is the solver's only source.
    observed.extend((p, stage.input_stamp(p.lstat())) for p in (*source.iterdir(), key))
    root = tmp/"root"
    for folder in ("etc/opkg", "etc/config", "lists", "tmp", "var/lock", "usr/lib/opkg/info"):
        (root/folder).mkdir(parents=True)
    (root/"etc/config/happy").write_bytes(config)
    (root/"usr/lib/opkg/status").write_bytes(status)
    for name in ("happy", *stage.RUNTIME_DEPENDS):
        (root/"usr/lib/opkg/info"/(name+".list")).touch()
    url = source.as_uri()
    conf = root/"etc/opkg.conf"
    conf.write_text(f"arch all 1\narch {arch} 100\ndest root /\nlists_dir ext /lists\n"
                    f"option check_signature\nsrc/gz happy {url}\n")
    env.update(PATH=str(usign.parent)+":/usr/bin:/bin", OPKG_KEYS=str(keys))

    def run(*args):
        return subprocess.run([opkg, "--offline-root", root, "--conf", conf, "--verify-program", a.opkg_key,
                               *args], cwd=tmp, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=30)

    def expect(text, *args):
        result = run(*args)
        require(not result.returncode and not result.stderr and result.stdout == text.encode(),
                "unexpected opkg result: "+args[0])

    original = snapshot(root)
    expect("", "compare-versions", a.old_version, "<<", a.version)
    expect(f"Downloading {url}/Packages.gz\nUpdated list of available packages in {root}//lists/happy\n"
           f"Downloading {url}/Packages.sig\nSignature check passed.\n", "update")
    before = snapshot(root)
    require(all(before.get(path) == pin for path, pin in original.items()), "projected input changed")
    expect(f"happy - {a.old_version} - {a.version}\n", "list-upgradable")
    expect("/etc/config/happy\n", "list-changed-conffiles")
    result = run("--noaction", "upgrade", "happy")
    check_plan(result.stdout, result.stderr, result.returncode, a.old_version, a.version, url+"/"+filename)
    index_sha = sha(stage.read_input(source/"Packages.gz", 16384))
    require(snapshot(root) == before and all(p.resolve(strict=True) == p and
            stage.input_stamp(p.lstat()) == stamp for p, stamp in observed), "inputs changed")
    return dict(scope="offline-happy-only", target=a.target, installed=a.old_version, candidate=a.version,
                statusSha256=a.status_sha256, configSha256=a.config_sha256, disabledSha256=sha(disabled.stdout),
                packagesGzSha256=index_sha,
                authorized=False, **checked)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("imagebuilder-host", "opkg-key", "status", "config", "feed", "public-key"):
        parser.add_argument("--"+key, type=Path, required=True, action=stage.SingleInput)
    for key in ("status-sha256", "config-sha256", "approved-app-uuid", "approved-files-uuid", "approved-port",
                "public-key-sha256", "old-version", "version", "ipk-sha256", "binary-sha256"):
        parser.add_argument("--"+key, required=True, action=stage.SingleInput)
    parser.add_argument("--target", choices=sorted(ipk["IPK_ARCH"]), required=True, action=stage.SingleInput)
    args = parser.parse_args()
    try:
        require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.getuid() == os.geteuid() != 0,
                "use a non-root Linux x86_64 workstation")
        with tempfile.TemporaryDirectory(prefix="happy-ipk-review-") as folder:
            result = review(args, Path(folder))
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, EOFError, subprocess.SubprocessError, ipk["zlib"].error) as exc:
        parser.exit(1, f"IPK offline plan refused ({type(exc).__name__}); keep the current service.\n")


if __name__ == "__main__":
    main()
