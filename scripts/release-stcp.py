"""Optional Actions producer only: prepare pinned Go inputs and export two unsigned helpers."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
release = runpy.run_path(str(HERE/"release-downloads.py"))
cohort = runpy.run_path(str(HERE/"build-managed-stcp-cohort.py"))
pair = cohort["pair"]
need, sha = release["require"], release["sha"]


def download(work):
    module = pair["MODULE"]+"@"+pair["VERSION"]
    record = json.loads(subprocess.check_output(["go","mod","download","-json",module],cwd=work))
    archive = Path(record["Zip"])
    need(record["Path"]+"@"+record["Version"] == module and sha(archive) == pair["ZIP"],
         "Wrong pinned FRP module")
    return archive


def dependencies(directory, role, target, arch):
    locks = [directory/name for name in ("go.mod","go.sum")]
    before = [sha(path) for path in locks]
    env = dict(os.environ,GOOS="linux",GOARCH=arch,CGO_ENABLED="0",GOAMD64="v1",GOARM64="v8.0")
    tag = "happy_managed_stcp_"+role
    command = ["go","list","-buildvcs=false","-mod=readonly","-deps","-tags="+tag,
               "-f","{{.ImportPath}}{{with .Module}} {{.Path}} {{.Version}} {{.Sum}}{{end}}",target]
    rows = subprocess.check_output(command,cwd=directory,env=env,text=True).splitlines()
    blocked = "golang.org/x/crypto/openpgp"
    need(rows and all(r.split()[0] != blocked and not r.startswith(blocked+"/") for r in rows),
         "Unsupported OpenPGP dependency")
    if role == "helper":
        deps = sorted({tuple(r.split()[1:]) for r in rows if len(r.split()) == 4})
        sums = {tuple(r.split()) for r in locks[1].read_text().splitlines()}
        raw = json.dumps(deps,separators=(",",":")).encode()
        need(set(deps) <= sums and hashlib.sha256(raw).hexdigest() == cohort["HELPER_DEPS_SHA256"],
             "Unreviewed helper graph")
    need(before == [sha(path) for path in locks], "Go locks changed")


def produce(version, temp):
    identity = release["source"](version)
    packages = ROOT/"bin/packages"
    desktop = sha(packages/"desktop.json")
    with tempfile.TemporaryDirectory(dir=temp) as name:
        work = Path(name)
        # No restored module cache, VCS fallback, private modules or global Go settings.
        os.environ.update(GOENV="off",GOWORK="off",GOTOOLCHAIN="local",GOFLAGS="",
                          GOPROXY="https://proxy.golang.org",GOSUMDB="sum.golang.org",
                          GOVCS="*:off",GOAUTH="off",GOPRIVATE="",GONOPROXY="",GONOSUMDB="",
                          GOINSECURE="",GOTELEMETRY="off",GOMODCACHE=str(work/"modules"))
        need(subprocess.check_output(["go","env","GOVERSION"]).strip() == b"go1.27.4","Wrong Go")
        archive = download(work)
        source,_ = pair["stage"](archive,work)
        for arch in release["ARCHES"]:
            dependencies(source,"helper","./cmd/happy-frp-managed-helper",arch)
            dependencies(ROOT,"owner","./cmd/happy",arch)
        # Compile only via the existing offline pairing gate. It inspects the
        # actual linked modules, source, web and all original package receipts.
        common = ["--source-commit",identity["sourceCommit"],"--source-tree",identity["sourceTree"],
                  "--version",version]
        output = work/"pair"
        subprocess.run([sys.executable,"-IBS",str(HERE/"build-linux-stcp-pair.py"),*common,
                        "--frp-zip",str(archive),"--reuse-desktop-sha256",desktop,
                        "--output",str(output)],check=True)
        pin = sha(output/"pairing.json")
        folder = temp/"HappySTCP"
        folder.mkdir(mode=0o700)
        digests = [pin,desktop]
        for arch,filename in release["stcp_names"](version).items():
            tar = folder/filename
            subprocess.run([sys.executable,"-IBS",str(HERE/"linux-stcp-companion.py"),"export",*common,
                            "--arch",arch,"--pair",str(output),"--pair-sha256",pin,"--output",str(tar)],
                           check=True)
            digests.append(sha(tar))
        pins = ":".join(digests)
        release["check_stcp"](identity,packages,release["record"](packages/"desktop.json"),folder,pins)
        return pins


if __name__ == "__main__":
    result = produce(os.environ["CANDIDATE_REF"],Path(os.environ["RUNNER_TEMP"]))
    with open(os.environ["GITHUB_OUTPUT"],"a") as f:
        print("pins="+result,file=f)
