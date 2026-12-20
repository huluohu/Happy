# 下载与发布

把发布提交推到 `main`，由 GitHub Actions 在 CI 通过后自动打标签并运行 [Happy release](../.github/workflows/release.yml)。不需要先手动创建 Release，也不需要点 Run workflow。

## 首批版本的下载范围

| 版本 | 架构 | 从哪里获取 |
| --- | --- | --- |
| Docker | x86-64、ARM64 | Docker Hub 的同一个版本标签 |
| OpenWrt | x86-64、ARM64 | 签名软件源；GitHub Release 同时提供 25.12 的 APK 和 24.10 的 IPK |
| Linux 原生 | x86-64、ARM64 | GitHub Release 的便携包和 systemd 原生包 |

这张表描述的是首批三个版本号（`v0.1.0`、`v0.1.1`、`v0.1.2`）在工作流中的产物范围，不表示这些版本已经发布。首批不含群晖、威联通、飞牛或 macOS；Docker 镜像不作为 GitHub Release 附件。 首批 systemd 包支持全新安装和同版本重启，不用于旧安装的升级、迁移或回滚。

## 发布前配置

1. 默认分支 CI 必须在要发布的同一提交上通过。GitHub 分支保护、标签保护和环境人工审批都不是工作流要求；已配置审批的环境仍按 GitHub 规则执行。工作流为发布作业声明所需的 `GITHUB_TOKEN` 权限，不需要另建 GitHub Token。
2. 使用 `happy-release`、`openwrt-signing`、`openwrt-feed` 环境存放下列发布配置。无需为正式版本额外开启项目发布开关；要暂停发布，可在 `happy-release` 环境把 `HAPPY_RELEASE_ENABLED` 设为小写 `false`。此开关不授予仓库写权限，也不改变签名或已配置的环境审批。预演环境 `openwrt-preview` 不放任何密钥。
3. 按 [Docker Hub 配置](docker-hub.md) 创建镜像仓库并锁定版本标签。仓库变量 `DOCKERHUB_REPOSITORY` 使用 `namespace/repository`。只在 `happy-release` 环境中提供 `DOCKERHUB_USERNAME` 和 `DOCKERHUB_TOKEN`，不要设置同名仓库或组织机密。
4. 参照 [OpenWrt 软件源](../packaging/native/openwrt-procd/README.md#github-actions)，为 OpenWrt 设置独立的 APK、索引、IPK 软件源密钥。仅在 `openwrt-signing` 环境中为每个角色设置 `OPENWRT_{APK,INDEX,IPK}_PRIVATE_B64` 机密和对应的 `_PUBLIC_B64`、`_PUBLIC_SHA256` 变量。允许 `openwrt-feed` 作业更新同名软件源分支。公开密钥应通过独立可信渠道交给安装者。正式发布后 x86_64 入口：[25.12 APK 索引](https://raw.githubusercontent.com/huluohu/Happy/openwrt-feed/stable/25.12/x86_64/packages.adb)、[24.10 IPK 索引](https://raw.githubusercontent.com/huluohu/Happy/openwrt-feed/stable/24.10/x86_64/Packages.gz)。ARM64 路径中将 `x86_64` 换成 `aarch64_generic`。
5. 首批三个版本号跳过此项。包含 NAS 的版本按 [NAS 发布要求](nas-release.md) 准备 `HAPPY_NAS_APPROVALS` 仓库变量。DSM 构建序号必须递增。QNAP 必须提供已独立审核的厂商服务；不能把手动前台目录重命名为 QPKG。NAS 产物不带厂商签名，不代表已通过应用商店或设备验收。

## 触发正式发布

把明确要发布的提交标题写为 `Release v1.2.3` 并正常推送到 `main`，CI 成功后 GitHub Actions 会自动创建该版本标签并启动正式发布。普通提交不会发版；已经存在的标签不会移动或覆盖。也可以先确认 CI 成功，再自己推送版本标签。无需新增 GitHub Token 或启用仓库保护。

先确定准备发布的提交。不要给提交消息带 `[skip ci]`、`[skip actions]` 或 `skip-checks: true` 等[跳过指令](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/skip-workflow-runs)的提交打发布标签；它们可能抑制标签的 `push` 工作流。手动预演仍可运行并给出警告。发布时请选择不带跳过指令且 CI 已通过的默认分支提交。不要移动或重建已有标签，也不要用另一项 GitHub Actions 作业的默认 `GITHUB_TOKEN` 推送该标签：这类推送[不会启动新的工作流](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow#triggering-a-workflow-from-a-workflow)。

普通推送到默认分支会触发 CI 和自动预览，不需要点 Run workflow。若要单独手动预演，可在 **Actions → Happy release → Run workflow** 选择默认分支并输入版本号。每段最多四位，不能带前导零，数字与点合计最多十个字符，不接受全零、后缀或分支名。预演不调用发布步骤。检查本次运行中的 `happy-downloads-…` 下载集合。包含 NAS 的版本另查 `happy-nas-…` 审核材料；审批未齐备时，预演包可能不含相应平台。预演的 `release.json` 标为 `dry-run`，OpenWrt 未签名。不能把预演成功当作已发布。

正式发布所需的本次运行工件请求保留 35 天，以覆盖环境审批；预演保留期不变。发布前请核对仓库及上级组织或企业的 GitHub Actions 工件保留上限至少为 35 天。该设置只影响新工件，不会延长已上传的工件；工件已过期时，不能换用其他运行的工件继续审批或发布。

正式发布开始后，原生构建先生成同一次运行锁定的 amd64、arm64 Linux 程序。Docker、OpenWrt 及所选版本包含的 NAS 包分开并行构建，复用这批已核对的程序，不重复编译 Happy；Docker 输出再逐架构核对实际程序摘要。统一核对来源提交、Git 树、架构和完整文件集。独立运行 Docker Hub 工作流的源码预演不能替代这条正式路径。正式模式若缺少必需的产物或输入，禁止以部分下载替代。统一检查后写入私有草稿，逐个核对远端文件摘要；然后推送 Docker Hub 与 OpenWrt 软件源。两个作业均成功后，重新核对同一草稿才公开。

## 下载与校验

在 [GitHub Releases](https://github.com/huluohu/Happy/releases) 选择版本，以该页文件列表为准。OpenWrt IPK 的签名保护来自软件源索引，并非每个 IPK 都有独立签名。

下载所需文件与 `SHA256SUMS.release`，先将校验文件的 SHA-256 与独立保存的发布摘要核对，再在 Linux 下载目录运行：

```sh
sha256sum SHA256SUMS.release
sha256sum --ignore-missing --check SHA256SUMS.release
```

确认实际选中的文件逐项显示 `OK`。`SHA256SUMS` 仅用于兼容旧工具。首批版本中它只覆盖四个 Linux 便携及 systemd 压缩包；校验 OpenWrt 请使用 `SHA256SUMS.release`。校验和不能替代签名。

三个发布渠道不是原子事务。失败时查看运行摘要和各渠道实际状态；草稿可能已创建，某个渠道也可能已经写入。工作流不删除、不覆盖已有资产。重跑失败作业时，如果同一私有草稿的版本、来源、发布清单和已有文件摘要均与原先核对过的产物一致，工作流只会补传缺失文件，再核对全部摘要。未确认的上传占位、同名文件摘要不符、草稿被改动或重新构建导致摘要变化，都应先人工检查；必要时使用新版本，不要移动标签。过期的运行工件不能作为补发依据。
