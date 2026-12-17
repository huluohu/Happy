# Docker 离线首装

仅用于**全新项目（无同名容器或数据卷）**。已有实例请看[升级与恢复](docker-advanced.md)。在 Linux 本机使用 Docker Engine 28.0+、Compose v2.24.4+、Bash 和 Python 3。整个过程不构建、不拉取。

进入与镜像同一提交的完整源码目录（仅自己可写），确认选中本地引擎，未设置 `DOCKER_HOST`、`DOCKER_CONTEXT`、`DOCKER_CONFIG`。仅接受系统或当前用户的标准本地套接字；远程上下文会停止，不会自动切换。在同一终端设置：

- `PAIR_DIR`：独占且内容不变的绝对目录，内含 `docker-pair.json`、`happy-linux-amd64.tar` 和 `happy-linux-arm64.tar`。
- `APPROVED_PAIR_SHA256` 和 `SOURCE_COMMIT`：分别从可信发布记录取得清单 SHA-256 和完整提交号，不要用待验文件自行生成核准值。
- `ARCH`：目标架构 `amd64` 或 `arm64`；`PROJECT`：未用过的项目名。默认单卷；如需[独立文件盘](docker-advanced.md#独立文件目录可选仍用这份-compose)，先按该页准备目录、环境和证书，不要先导入。

## 1. 核对归档，加载所选架构，固定镜像

整段执行。先离线校验两份归档，再复核选中 tar 的摘要、加载并向引擎查询完整配置 ID。只有与核准的 `imageID` 一致才生成新的 Compose 覆盖文件。

```bash
happy_load() {
  local receipt archive actual endpoint
  happy_socket=
  happy_compose=()
  [[ -n $PROJECT && -n $PAIR_DIR && ! -v DOCKER_HOST && ! -v DOCKER_CONTEXT && ! -v DOCKER_CONFIG ]] || return 1
  endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}') || return 1
  [[ $endpoint == unix:///var/run/docker.sock || $endpoint == "unix:///run/user/$UID/docker.sock" ]] || return 1
  happy_socket=$endpoint
  receipt=$(python3 -IB scripts/pin-docker-native.py --inspect-before-load \
    --pair "$PAIR_DIR/docker-pair.json" --pair-sha256 "$APPROVED_PAIR_SHA256" \
    --revision "$SOURCE_COMMIT" --repository huluohu/Happy --arch "$ARCH") || return 1
  printf '%s\n' "$receipt"
  IFS=" " read -r archive APPROVED_ARCHIVE_SHA256 IMAGE_ID < <(
    python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d["archive"], d["archiveSHA256"], d["imageID"])' <<< "$receipt"
  ) || return 1
  actual=$(sha256sum < "$PAIR_DIR/$archive") || return 1
  [[ ${actual%% *} == "$APPROVED_ARCHIVE_SHA256" ]] || return 1
  docker --host "$happy_socket" image load --input "$PAIR_DIR/$archive" || return 1
  actual=$(docker --host "$happy_socket" image inspect --format '{{.Id}}' "$IMAGE_ID") || return 1
  [[ $actual == "$IMAGE_ID" ]] || return 1
  PIN="$PWD/docker-compose.local-release.yml"
  python3 -IB scripts/pin-docker-native.py --pair "$PAIR_DIR/docker-pair.json" \
    --pair-sha256 "$APPROVED_PAIR_SHA256" --revision "$SOURCE_COMMIT" \
    --repository huluohu/Happy --arch "$ARCH" --image "$IMAGE_ID" --output "$PIN" || return 1
  docker --host "$happy_socket" compose -p "$PROJECT" --project-directory "$PWD" -f docker/compose/source.yml -f "$PIN" config --quiet || return 1
  happy_compose=(docker --host "$happy_socket" compose -p "$PROJECT" --project-directory "$PWD" -f docker/compose/source.yml -f "$PIN")
}
happy_load && printf '已核对本地镜像及配置：%s\n' "$IMAGE_ID"
```

只有看到最后的“已核对本地镜像及配置”才能继续。`archive-verified-not-loaded` 只代表归档通过。加载结果不明时用回执里的 `imageID` 在原终端单独执行 `docker --host "${happy_socket:?}" image inspect --format '{{.Id}}' "$IMAGE_ID"` 核对；这只能证明本地存在，不能证明是本次导入。如果引擎只返回清单或索引 ID、找不到镜像或结果不一致，停下核查，不要换标签、重载或改用源码构建。已有覆盖文件不会被覆盖。

**双挂载请在此分流**：继续[双挂载核对和初始化](docker-advanced.md#用已加载的本地镜像启动不构建不拉取)，不要执行下面的单卷步骤。

## 2. 默认单卷：登记管理员并启动

确认未启用 `happy-storage-template`，准备好[密码策略](password-policy.md#format-and-provenance)文件 `./password-policy.json`。生成的覆盖文件已设置 `pull_policy: never`，两次初始化都要使用它。在原终端逐步执行，输入用户名、显示名、密码和完整确认编号。失败请停下核对，勿删卷重试。

```bash
[[ ${#happy_compose[@]} -gt 0 ]] &&
receiver=$(cat docker/receive-private-file.sh) && [[ -n $receiver ]] &&
"${happy_compose[@]}" run --rm --no-deps -T --entrypoint /bin/sh happy \
  -c "$receiver" -- password-policy.json < ./password-policy.json &&
"${happy_compose[@]}" run --rm --no-deps -it happy \
  -data /var/lib/happy -identity-action initialize-interactive \
  -password-policy /var/lib/happy/password-policy.json &&
"${happy_compose[@]}" up -d --wait --no-build --pull never happy
```

在本机打开 <http://127.0.0.1:16666> 登录。以后保留同一项目名和两个 `-f`，例如在当前终端运行 `"${happy_compose[@]}" ps`。配置在 Happy 内修改，无需更改 Compose。

可选：仅查看程序版本，用 `docker --host "${happy_socket:?}" run --rm --pull never --network none --read-only "$IMAGE_ID" version`，不挂载数据卷。
