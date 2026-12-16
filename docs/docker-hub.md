# Docker Hub 双架构镜像

从正式发行版首次安装，请看[按索引摘要首装](docker-hub-install.md)。

在 GitHub Actions 中单独运行 **Docker Hub dual architecture**，输入如 `v1.2.3`，只会构建并核对 Linux amd64 和 arm64。无需提供 Docker Hub 凭据，也不会发布标签。下载的 `happy.oci.tar` 是多架构 OCI 归档，不是[离线首装](docker-prebuilt.md)使用的两份单架构 tar。

## 发布前一次性配置

1. 在 Docker Hub 建好**公开**目标仓库，给版本标签开启[不可变标签](https://docs.docker.com/docker-hub/repos/manage/hub-images/immutable-tags/)（可选全部标签不可变）。工作流不替换已有版本；服务端锁定可防止其他发布者在检查和上传之间抢写同一版本。
2. 在 GitHub 仓库 **Settings → Secrets and variables → Actions** 中，新增变量 `DOCKERHUB_REPOSITORY`（实际的 `namespace/repository`，小写，不带域名或标签）。在 **Settings → Environments → happy-release** 设置环境变量 `HAPPY_RELEASE_ENABLED=true`，并只在该环境添加机密 `DOCKERHUB_USERNAME` 和 `DOCKERHUB_TOKEN`，不要设置同名仓库或组织机密。仅授予目标仓库所需的读取与推送权限，无需删除权限。组织仓库名不必与登录名相同。
3. 将 `happy-release` 环境限制为受信任的版本标签并配置审批。为 `v*` 设置 GitHub 标签保护规则，限制创建、修改和删除。仅从已审核的提交创建新版本标签，例如 `v1.2.3`。

统一工作流先构建两个架构，按同一次运行的索引摘要取回并复核镜像。发布后不使用发布凭据，按版本标签和摘要分别核对索引，再按摘要核对两个平台的清单。全部从匿名入口可读且字节相符才输出发布回执。这不等同于已拉取所有层。没有 `latest`，也不会逐个架构改写版本标签。

## 获取和复核

在正式发布记录中核对完整版本和 `docker.io/命名空间/仓库@sha256:…`。首装助手会在拉取前校验双架构索引，并在拉取后核对本机镜像；不要把可变标签、单架构清单或 OCI 归档文件的 SHA-256 当作索引摘要。配置和用户文件不随镜像分发。

如发布中断，先核对远端标签，再决定是否重跑。同一版本已存在时只复核，不覆盖、不删除；摘要不同请使用新版本号。只重跑发布任务时，工作流按同一次运行中构建任务返回的产物 ID 取回原归档，并复核索引摘要。如果镜像标签已存在，但匿名核对未确认，检查仓库是否公开并使用原归档重跑失败作业。归档过期、丢失或无法确认原摘要时，不要为已部分发布的版本重新构建后覆盖；先核对各渠道，必要时使用新版本号。不要把仅构建成功视为发布成功。
