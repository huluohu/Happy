#!/usr/bin/env python3
"""Publish the original v0.1.3 Linux artifacts independently of other platforms."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
from urllib.request import Request, urlopen
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

REPO = "huluohu/Happy"
REPO_API = "repos/" + REPO
REPO_ID = 1443073202
VERSION = "v0.1.3"
SOURCE = "479caea8b14fc81d9cd80da6b883cd15f5648c7f"
SOURCE_TREE = "394650a07ad07e85071f0bfacb16f136972ca9f8"
RUN = 50728743425
DOWNLOAD_BASE = f"https://github.com/{REPO}/releases/download/{VERSION}/"
ARCHIVES = {
    "desktop": (17410950343, "e64625b72dedb754aeb234b69e490526cb4000a2ced461ba7905bc57a60a6a05"),
    "install": (17411040086, "7b95851d5c869795140fd363b5bd29a582cae289448120230361250c66c07c4c"),
}
PINS = {
    "happy-native-v0.1.3-linux-amd64.tar.gz": "0f1554684a48acf3dc4fd2a02da24079b1ceee53a9bdbfab781a1bfea03e7d54",
    "happy-native-v0.1.3-linux-arm64.tar.gz": "ca763ef2e9501d1e911ba53d5b972ad435bfc4297edcd5c1f286732112a91a26",
    "happy-v0.1.3-linux-amd64.tar.gz": "143b8085525eca20776774245db487288b8de397bb8d5417e1fc7508f5ab875d",
    "happy-v0.1.3-linux-arm64.tar.gz": "8fb2e3d424d373afd3664ed0ca5c7f3573b3bd70d4c069120fa851799a8b04b5",
}
ROSTER = {name: ("install" if name.startswith("happy-native-") else "desktop") for name in PINS}
MEMBERS = {
    "desktop": set(PINS) | {"SHA256SUMS","desktop.json",
                            "happy-v0.1.3-darwin-amd64.tar.gz","happy-v0.1.3-darwin-arm64.tar.gz"},
    "install": {name for name, kind in ROSTER.items() if kind == "install"} | {"linux-restart.json"},
}
TITLE = "Happy v0.1.3 · Linux 原生版"
BODY = (
    "本次发布包含 Linux x86-64 和 ARM64 的便携版与 systemd 安装包。"
    "systemd 安装包仅支持全新安装和同版本重启，不支持跨版本升级、迁移或回滚。"
    "Docker、OpenWrt 及 NAS 不在此下载清单中。\n\n"
    "下载后使用 SHA256SUMS.release 核对文件。\n"
)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and 0 < s.st_size <= 256 << 20,
            "Unexpected local artifact file")
    with path.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


def checksums(folder, names):
    return "".join(digest(folder/name)+"  "+name+"\n" for name in sorted(names))


def manifest_bytes():
    row={"version":VERSION,"sourceCommit":SOURCE,"sourceTree":SOURCE_TREE,"files":PINS,
         "releaseScope":"linux-native","linuxSystemd":"fresh-install-and-same-release-restart"}
    return (json.dumps(row,sort_keys=True,indent=2)+"\n").encode("ascii")


def assemble(inputs, output):
    require(not os.path.lexists(output), "Linux release staging already exists")
    for kind, (_, pin) in ARCHIVES.items():
        require(digest(inputs/(kind+".zip")) == pin, "Wrong GitHub artifact archive digest")
    with tempfile.TemporaryDirectory(prefix=".linux-release-", dir=output.parent) as temp:
        stage = Path(temp)/"complete"
        stage.mkdir(mode=0o700)
        for kind in ARCHIVES:
            with ZipFile(inputs/(kind+".zip")) as archive:
                members = archive.infolist()
                require(len(members)==len(MEMBERS[kind]) and {i.filename for i in members}==MEMBERS[kind],
                        "Wrong GitHub artifact roster")
                for i in members:
                    require(i.orig_filename == i.filename and not i.is_dir() and not i.flag_bits & 1
                            and stat.S_IFMT(i.external_attr >> 16) in (0,stat.S_IFREG)
                            and i.compress_type in (ZIP_STORED, ZIP_DEFLATED)
                            and 0 < i.file_size <= 100 << 20, "Unsafe GitHub artifact member")
                    if ROSTER.get(i.filename) != kind:
                        continue
                    target = stage/i.filename
                    with archive.open(i) as src, target.open("xb") as dst:
                        shutil.copyfileobj(src,dst,1 << 20)
                    require(target.stat().st_size==i.file_size and digest(target)==PINS[i.filename],
                            "Wrong Linux release package digest")
        require({p.name for p in stage.iterdir()} == set(PINS), "Incomplete Linux download set")
        (stage/"release.json").write_bytes(manifest_bytes())
        (stage/"SHA256SUMS.release").write_text(checksums(stage,set(PINS)|{"release.json"}),encoding="ascii")
        stage.rename(output)
    return {p.name:digest(p) for p in output.iterdir()}


def api(endpoint, method="GET", payload=None, path=None):
    args=["gh","api","--method",method]
    if endpoint.endswith("?per_page=100"):
        args.extend(["--paginate","--slurp"])
    if payload is not None:
        args.extend(["--input","-"])
    if path is not None:
        args.extend(["-H","Content-Type: application/octet-stream","--input",str(path)])
    raw=subprocess.check_output(args+[endpoint],input=None if payload is None else json.dumps(payload).encode(),timeout=180)
    return json.loads(raw)


def tag_guard(call):
    ref=call(REPO_API+"/git/ref/tags/"+VERSION)
    require(ref.get("ref")=="refs/tags/"+VERSION and ref.get("object",{}).get("type")=="commit"
            and ref["object"].get("sha")==SOURCE,"Original release tag changed")


def checked_assets(row, paths, draft, release_id):
    require(row.get("id") == release_id and row.get("tag_name")==VERSION and row.get("target_commitish")==SOURCE
            and row.get("name")==TITLE and row.get("draft") is draft and row.get("prerelease") is False,
            "Wrong Linux release metadata")
    assets=row.get("assets")
    require(isinstance(assets,list) and len(assets)==len(paths)
            and {a["name"] for a in assets}==set(paths),"Wrong GitHub release asset roster")
    for asset in assets:
        p=paths[asset["name"]]
        require(asset.get("digest")=="sha256:"+digest(p) and asset.get("size")==p.stat().st_size
                and (draft or asset.get("browser_download_url")==DOWNLOAD_BASE+p.name)
                and asset.get("state")=="uploaded","Wrong uploaded Linux package")


def publish(output, call=api):
    expected=set(PINS)|{"release.json","SHA256SUMS.release"}
    require({p.name for p in output.iterdir()}==expected,"Wrong Linux staging roster")
    for name,pin in PINS.items():
        require(digest(output/name)==pin,"Linux package changed after staging")
    require((output/"release.json").read_bytes()==manifest_bytes(),"Wrong release manifest")
    require((output/"SHA256SUMS.release").read_text(encoding="ascii")
            ==checksums(output,expected-{"SHA256SUMS.release"}),"Wrong release checksums")
    tag_guard(call)
    pages=call(REPO_API+"/releases?per_page=100")
    require(isinstance(pages,list) and all(isinstance(page,list) for page in pages),"Could not verify existing releases")
    require(not any(r["tag_name"]==VERSION for page in pages for r in page),"GitHub release already exists; no replacement made")
    row=call(REPO_API+"/releases","POST",dict(tag_name=VERSION,target_commitish=SOURCE,name=TITLE,
                                             body=BODY,draft=True,prerelease=False))
    release_id=row.get("id")
    require(type(release_id) is int and 0<release_id<1<<53,"Missing draft release ID")
    checked_assets(row,{},True,release_id)
    paths={name: output/name for name in sorted(expected)}
    for name,path in paths.items():
        call(f"https://uploads.github.com/{REPO_API}/releases/{release_id}/assets?name={name}","POST",path=path)
    endpoint=REPO_API+f"/releases/{release_id}"
    checked_assets(call(endpoint),paths,True,release_id)
    tag_guard(call)
    call(endpoint,"PATCH",dict(draft=False))
    checked_assets(call(endpoint),paths,False,release_id)
    return release_id


def inputs():
    root=Path(os.environ["RUNNER_TEMP"])
    event=json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_bytes())
    repo=event["repository"]
    require(os.environ["GITHUB_EVENT_NAME"]=="push" and os.environ["GITHUB_REF"]=="refs/heads/main"
            and os.environ["GITHUB_REPOSITORY"]==REPO and event["ref"]=="refs/heads/main"
            and event["after"]==os.environ["GITHUB_SHA"]
            and all(event.get(k) is False for k in ("created","deleted","forced"))
            and repo["id"]==REPO_ID and repo["full_name"]==REPO and repo["default_branch"]=="main"
            and os.environ.get("HAPPY_RELEASE_ENABLED")=="true","Not an enabled canonical main push")
    return root


def fetch(inputs):
    inputs.mkdir(mode=0o700)
    for kind,(artifact_id,_) in ARCHIVES.items():
        row=api(REPO_API+f"/actions/artifacts/{artifact_id}")
        producer=row["workflow_run"]
        prefix="happy-candidate" if kind=="desktop" else "happy-native-restart"
        require(row["id"]==artifact_id and row["expired"] is False
                and row["name"]==f"{prefix}-{SOURCE}-{RUN}-1"
                and row["digest"]=="sha256:"+ARCHIVES[kind][1]
                and producer["id"]==RUN and producer["head_sha"]==SOURCE and producer["head_branch"]==VERSION
                and producer["repository_id"]==REPO_ID and producer["head_repository_id"]==REPO_ID,
                "Unexpected original GitHub artifact")
        with (inputs/(kind+".zip")).open("xb") as out:
            subprocess.run(["gh","api",REPO_API+f"/actions/artifacts/{artifact_id}/zip"],
                           stdout=out,check=True,timeout=300)


def public_readback(output, release_id):
    def read(url,method):
        with urlopen(Request(url,method=method,headers={"User-Agent":"Happy Linux release readback"}),timeout=45) as res:
            return res.read() if method=="GET" else res.headers
    public=json.loads(read("https://api.github.com/"+REPO_API+"/releases/tags/"+VERSION,"GET"))
    checked_assets(public,{p.name:p for p in output.iterdir()},False,release_id)
    for p in output.iterdir():
        require(int(read(DOWNLOAD_BASE+p.name,"HEAD")["Content-Length"])==p.stat().st_size,
                "Public asset download size differs")


if __name__=="__main__":
    try:
        os.umask(0o077)
        root=inputs()
        downloads=root/"happy-original-linux"
        if sys.argv[1:]==["assemble"]:
            fetch(downloads)
            assemble(downloads,root/"linux-release")
        elif sys.argv[1:]==["publish"]:
            output=root/"linux-release"
            release_id=publish(output)
            public_readback(output,release_id)
            print(f"https://github.com/{REPO}/releases/tag/{VERSION}")
        else:
            raise ValueError("Expected assemble or publish")
    except ValueError as exc:
        sys.exit(str(exc))
    except (OSError, subprocess.SubprocessError, KeyError, TypeError):
        sys.exit("Linux GitHub Release operation did not finish. Check the existing release before retrying.")
