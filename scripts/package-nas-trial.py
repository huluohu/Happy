#!/usr/bin/env python3
"""Assemble a private, offline QNAP trial from a pinned Docker image save archive."""
import argparse
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("nas_image", ROOT / "scripts/verify-nas-image.py")
IMAGE = importlib.util.module_from_spec(spec)
spec.loader.exec_module(IMAGE)

PAYLOAD = (
    "THIRD_PARTY_NOTICES.md",
    "docker/receive-private-file.sh",
    "docker/verify-nas-engine.py",
    "docker/verify-nas-runtime.py",
    "docker/verify-restore-mount.py",
    "docs/password-policy.md",
    "scripts/verify-nas-image.py",
)


PACKAGE_INPUTS = (*PAYLOAD, "docker/compose/source.yml", "scripts/render-nas-compose.py",
                  "scripts/package-nas-trial.py")


def committed_inputs(revision):
    IMAGE.require(re.fullmatch(r"[a-f0-9]{40}", revision),
                  "source revision must be a full Git commit SHA")

    def git(*args):
        try:
            return subprocess.run(
                ["git", "--no-optional-locks", "--no-replace-objects", *args],
                cwd=ROOT, check=True, capture_output=True, timeout=15,
            ).stdout
        except (OSError, subprocess.SubprocessError) as error:
            raise ValueError("source must be an exact committed QNAP checkout") from error

    top = git("rev-parse", "--show-toplevel").decode().strip()
    IMAGE.require(Path(top) == ROOT and git("rev-parse", "--verify", "HEAD").decode().strip() == revision,
                  "source checkout must be at the exact image revision")
    IMAGE.require(not git("status", "--porcelain=v1", "--untracked-files=all"),
                  "source checkout must be clean")
    entries = {}
    for row in git("ls-tree", "-rz", "--full-tree", revision, "--", *PACKAGE_INPUTS).split(b"\0"):
        if row:
            meta, name = row.split(b"\t", 1)
            mode, kind, obj = meta.split()
            IMAGE.require(kind == b"blob" and mode in (b"100644", b"100755"),
                          "source package input is not a committed regular file")
            entries[name.decode()] = obj.decode()
    IMAGE.require(set(entries) == set(PACKAGE_INPUTS), "source package inputs are not all committed")
    snapshot = {}
    for name, obj in entries.items():
        path = ROOT / name
        raw = git("cat-file", "blob", obj)
        IMAGE.require(path.is_file() and not any(p.is_symlink() for p in (path, *path.parents))
                      and path.read_bytes() == raw, "source package input differs from committed bytes")
        snapshot[name] = raw
    return snapshot


def json_bytes(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def entry(name):
    info = zipfile.ZipInfo(name)
    info.compress_type = zipfile.ZIP_DEFLATED if name == "happy-image.tar" else zipfile.ZIP_STORED
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | 0o644) << 16
    return info


def storage_guide(args, guide):
    # Keep the already documented single-volume trial text byte-for-byte by default.
    start, rest = guide.split("## 2. 创建测试应用\n", 1)
    _, references = rest.split("[QNAP 镜像格式说明]", 1)
    return start + f"""## 2. 创建独立文件目录试装

先在 NAS 上准备实际的专用目录 `{args.storage_dir}`。它须已存在、可写、归容器
用户 `10001:10001` 所有、权限 `0700`，不与任何旧部署共用。目录缺失时不会自动
创建。账户和设置放在新项目的命名卷，文件写入单独目录。只在隔离测试环境内操作。
启动前核对已有 Docker 网络和 NAS 主机路由。若与试装网段 `172.30.92.0/24`
重叠，停止试装；不要只改 Compose 网段或 Happy 的管理网段其中一处。
可在 Container Station 验证 `happy-qnap.yml`，但先不要启动；用下面的私有输入流程
准备管理 HTTPS 和管理员。项目名、镜像 ID 和端口必须与导入后的核对结果一致。

## 3. 配置 HTTPS、管理员与文件库

在已有且获准的 NAS 终端中，进入解包目录。用自己的 `0600` 私有文件准备：
- `password-policy.json`：按[密码策略格式](docs/password-policy.md)准备。
- `management-tls.json`：只含 `certificatePEM` 和 `privateKeyPEM` 两个字符串；
  证书 SAN 须含 `localhost`。将对应的可信 CA 单独存为 `management-ca.pem`。
- `owner-input.json`：在登记管理员后填入同一现有管理员的 `username` 和
  `password` 两个字段。不要把凭据放进命令行或环境变量。

以下命令不拉取镜像。确认是全新测试项目与全新卷，导入期间请勿并发操作。
主机需有 `sha256sum`，两份 HTTPS 输入分别核对、分别写入。任何一步失败都应停止，
保留已导入的文件并核实原因，不要在非空卷上重跑本段：

~~~sh
P=happy-qnap-trial
dc() {{ docker compose -p "$P" -f happy-qnap.yml "$@"; }}
(
  set +x
  receiver=$(cat docker/receive-private-file.sh) || exit 1
  test -n "$receiver" || exit 1
  dc create --no-build --pull never happy || exit 1
  # 首次导入只用于空应用卷；不清空已有卷，也不读其中的文件。
  dc run --rm --no-deps -T --entrypoint /bin/sh happy -c '
    cd /var/lib/happy && test -r . && test -x . || exit 1
    for item in .[!.]* ..?* *; do
      if test -e "$item" || test -L "$item"; then exit 1; fi
    done
  ' || exit 1
  for name in management-tls.json management-ca.pem; do
    file="/your/private/$name"
    expected=$(sha256sum < "$file") || exit 1
    dc run --rm --no-deps -T --entrypoint /bin/sh happy \\
      -c "$receiver" -- "$name" "${{expected%% *}}" < "$file" || exit 1
  done
  dc run --rm --no-deps -T --entrypoint /bin/sh happy \\
    -c "$receiver" -- password-policy.json < /your/private/password-policy.json || exit 1
  dc run --rm --no-deps -it happy \\
    -data /var/lib/happy -identity-action initialize-interactive \\
    -password-policy /var/lib/happy/password-policy.json
)
~~~

先核对并输入管理员登记提示中的完整计划 ID。登记成功后才准备上述
`owner-input.json`，并继续执行：

~~~sh
dc run --rm --no-deps -T --entrypoint /bin/sh happy \\
  -c "$(cat docker/receive-private-file.sh)" -- owner-input.json < /your/private/owner-input.json
dc run --rm --no-deps -it happy folders-enroll \\
  --data=/var/lib/happy --media-root=/var/lib/happy-storage \\
  --owner-input=/var/lib/happy/owner-input.json
~~~

核对计划中的独立文件根目录，输入显示的完整计划 ID。仅在登记成功后删除临时输入
（同时依本地规则清理终端上的私有输入副本），再启动：

~~~sh
dc run --rm --no-deps -T --entrypoint /bin/rm happy -- /var/lib/happy/owner-input.json
dc up --no-build --pull never -d --wait happy
~~~

从已获准的客户端运行 `ssh -N -L 127.0.0.1:{args.port}:127.0.0.1:{args.port} user@nas`，
配置浏览器信任自己准备的 CA，再打开 `https://localhost:{args.port}`。不要忽略证书错误
或改用 HTTP。登录后在「文件」页保存、下载一个测试文件，并在保留两处挂载的情况下
重建测试容器，重新登录并核对文件。只读运行核对工具
`docker/verify-nas-runtime.py --help` 支持用 `--storage-dir` 核对单独目录。
尚未通过真机、升级或成对恢复验收。

[QNAP 镜像格式说明]""" + references


def default_guide(args):
    arch = "Intel/AMD 64 位" if args.arch == "amd64" else "ARM 64 位"
    return f"""# 大喜 Happy：威联通 QNAP 离线试装

面向 {arch}（linux/{args.arch}）的 Container Station 3。不是 QPKG、
不是 OpenWrt 安装包，也不是可升级既有生产实例的正式版本。
归档与配置可离线核验，尚未通过 QNAP 真机验收。请只创建新测试应用和新数据卷。

**只在与日常局域网隔离的环境试装。** 即使配置了 `127.0.0.1`，Docker Engine
早于 28.0.0 时同网段设备仍可能访问管理端口。安装前可在 NAS 本地终端运行
`python3 docker/verify-nas-engine.py`。检查只读本机引擎版本，不修改设置；
旧版本、未知版本或查不到版本时不进入普通局域网试装。通过只代表版本下限，
不证明防火墙、厂商补丁或接入范围。[Docker 官方端口说明](https://docs.docker.com/engine/network/port-publishing/)

## 1. 校验并导入镜像

解压本 ZIP 后，在此目录执行 `sha256sum -c SHA256SUMS`（GNU），
或 `shasum -a 256 -c SHA256SUMS`（macOS）。ZIP 的 SHA-256 必须
与随下载说明单独提供的摘要一致。镜像由标准 `docker image save` 生成，
本包不含任何账户、密码、私钥或实例卷。镜像详细核验可用 Python 3.11+：

```sh
python3 scripts/verify-nas-image.py --archive happy-image.tar \\
  --sha256 {args.sha256} \\
  --image-id {args.image_id} \\
  --revision {args.revision} --arch {args.arch}
```

在 Container Station 的 Images → Import 里选择 `happy-image.tar`，不要选择
本 ZIP。导入前先确认 `happy-private:{args.revision}` 标签不存在，
或确实引用 `{args.image_id}`。已经指向其他镜像时不要覆盖。
导入后再次核对镜像 ID 与 `linux/{args.arch}`。

## 2. 创建测试应用

在 Applications → Create 中粘贴 `happy-qnap.yml`，使用新项目名，例如
`happy-qnap-trial`。先 Validate 再创建。配置不拉取、不构建镜像；
只用一个命名持久卷，并仅在 NAS 的回环地址发布管理端口 {args.port}。
校验失败、端口占用或型号不符时停止。不要移除安全配置、映射全网卡或改用生产卷。

## 3. 登记账户并检查实际运行

先按 [密码策略格式](docs/password-policy.md) 在自己的私有目录准备
`password-policy.json`（权限 0600，来源合法），不使用公开或测试密码表。
在已有且获准的 NAS 终端中，进入解包目录，核对项目名指向新应用和新数据卷：

```sh
P=happy-qnap-trial  # 改为 Container Station 中的实际项目名
docker compose -p "$P" -f happy-qnap.yml ps
docker compose -p "$P" -f happy-qnap.yml stop happy
docker compose -p "$P" -f happy-qnap.yml run --rm --no-deps -T \\
  --entrypoint /bin/sh happy -c "$(cat docker/receive-private-file.sh)" \\
  -- password-policy.json < /your/private/password-policy.json
docker compose -p "$P" -f happy-qnap.yml run --rm --no-deps -it happy \\
  -data /var/lib/happy -identity-action initialize-interactive \\
  -password-policy /var/lib/happy/password-policy.json
docker compose -p "$P" -f happy-qnap.yml up -d
```

仅新数据卷初始化。在终端逐项输入自己的账号和密码，核对计划并输入
本次完整计划 ID；确认登记成功后才执行最后一行。若初始化或设备的 Compose
语法不兼容，停止，不删除既有数据或绕过限制。
从已获准且支持转发的客户端终端访问：

```sh
ssh -N -L 127.0.0.1:{args.port}:127.0.0.1:{args.port} user@nas
```

在发起隧道的客户端打开 `http://127.0.0.1:{args.port}`。登录后保存一条测试
配置，重建测试容器并以原账户复核；不要删除数据卷。额外只读核对工具
`docker/verify-nas-runtime.py --help`（Python 3）可核对真实容器的版本、
健康、安全配置、管理端口和挂载。它不代表已验收升级或备份恢复。

[QNAP 镜像格式说明](https://www.qnap.com/en-uk/how-to/faq/article/docker-oci-image-import-container-station-invalid-file-format)
· [Container Station 3 操作说明](https://www.qnap.com/en-us/how-to/tutorial/article/how-to-use-container-station-3)
"""


def package(args):
    output = args.output.absolute()
    IMAGE.require(output.suffix == ".zip" and ".." not in output.parts and
                  not any(p.is_symlink() for p in (output, *output.parents)),
                  "insecure output path")
    parent = output.parent.stat()
    IMAGE.require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid() and
                  not parent.st_mode & 0o022 and not output.exists(),
                  "output must be a new file in a private operator-owned directory")
    committed = committed_inputs(args.revision)
    report = IMAGE.verify(args)
    IMAGE.require(report["repo_tags"] == ["happy-private:" + args.revision],
                  "the archive must retain the exact local Happy tag")
    # Render from the same immutable source snapshot as the bundled tools.
    # Do not read the live Compose/template a second time after the check.
    with tempfile.TemporaryDirectory(prefix="happy-qnap-render-") as render_root:
        directory = Path(render_root)
        (directory / "scripts").mkdir()
        (directory / "docker/compose").mkdir(parents=True)
        for name in ("docker/compose/source.yml", "scripts/render-nas-compose.py"):
            (directory / name).write_bytes(committed[name])
        renderer = [sys.executable, "-B", str(directory / "scripts/render-nas-compose.py"),
                    "--revision", args.revision, "--arch", args.arch, "--port", str(args.port)]
        if args.storage_dir is not None:
            renderer += ["--storage-dir", args.storage_dir]
        compose = subprocess.run(renderer, check=True, capture_output=True, timeout=15).stdout
    manifest = {
        "kind": "happy-qnap-offline-trial",
        "qualification": "archive-and-config-preflight-only",
        "qnap_hardware_verified": False,
        "network_scope": "isolated-trial-only",
        "image_id": args.image_id, "image_revision": args.revision,
        "package_source_revision": args.revision,
        "image_archive_sha256": args.sha256, "image_tag": report["repo_tags"][0],
        "platform": report["platform"], "port": args.port,
    }
    contents = {name: committed[name] for name in PAYLOAD}
    guide = default_guide(args)
    if args.storage_dir is not None:
        manifest["storage"] = {"profile": "separate-files", "directory": args.storage_dir}
        guide = storage_guide(args, guide)
    contents.update({"happy-qnap.yml": compose, "manifest.json": json_bytes(manifest),
                     "开始.md": guide.encode()})
    sums = {name: hashlib.sha256(raw).hexdigest() for name, raw in contents.items()}
    sums["happy-image.tar"] = args.sha256
    contents["SHA256SUMS"] = "".join(f"{digest}  {name}\n" for name, digest in sorted(sums.items())).encode()
    fd, path = tempfile.mkstemp(prefix=".happy-qnap-", dir=output.parent)
    try:
        with os.fdopen(fd, "w+b") as temp:
            with zipfile.ZipFile(temp, "w", allowZip64=True) as target:
                for name, raw in sorted(contents.items()):
                    target.writestr(entry(name), raw)
                source = os.open(args.archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(source, "rb") as stream, target.open(entry("happy-image.tar"), "w", force_zip64=True) as saved:
                    st = os.fstat(stream.fileno())
                    IMAGE.require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= IMAGE.MAX_ARCHIVE_BYTES,
                                  "invalid archive during packaging")
                    h, remaining = hashlib.sha256(), st.st_size
                    while remaining:
                        chunk = stream.read(min(1024*1024, remaining))
                        IMAGE.require(bool(chunk), "archive shortened during packaging")
                        saved.write(chunk)
                        h.update(chunk)
                        remaining -= len(chunk)
                    IMAGE.require(not stream.read(1) and h.hexdigest() == args.sha256,
                                  "archive changed during packaging")
            temp.flush()
            os.fsync(temp.fileno())
            temp.seek(0)
            final = hashlib.file_digest(temp, "sha256").hexdigest()
        os.link(path, output)  # Atomic publication without overwriting any existing file.
    finally:
        os.unlink(path)
    return {**manifest, "zip_sha256": final}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ("archive", "output"):
        parser.add_argument("--" + flag, type=Path, required=True)
    for flag in ("sha256", "image-id", "revision"):
        parser.add_argument("--" + flag, required=True)
    parser.add_argument("--arch", choices=("amd64", "arm64"), required=True)
    parser.add_argument("--port", type=int, default=16666)
    parser.add_argument("--storage-dir", help="dedicated existing NAS files directory under /share; enables private HTTPS")
    args = parser.parse_args()
    try:
        result = package(args)
    except subprocess.SubprocessError:
        parser.exit(1, "NAS trial assembly refused: reviewed Compose could not be rendered\n")
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError) as err:
        parser.exit(1, f"NAS trial assembly refused: {err}\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
