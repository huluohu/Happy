# NAS 原生包发布配置

`v0.1.0` 不包含 NAS 包：该版本仅发布 Docker（x86-64 和 ARM64）、OpenWrt 和 Linux 原生下载。这个例外绑定版本号；其他正式版本仍需按以下规则审核 NAS 包。GitHub 受保护标签、同一提交的 CI、Docker Hub 镜像校验和 OpenWrt 签名软件源校验均不变。

GitHub Actions 使用本次版本的 Linux 原生构建，不另编译、不部署设备。只把可公开的配置放进仓库变量 `HAPPY_NAS_APPROVALS`，不要放账号、令牌、带签名的 URL、证书或私钥。限制变量编辑权限和发布标签写入权限，审核人与提交者分开。此流程不生成签名，不向应用商店提交。

## 先预演，再批准同一提交

1. 选定 `vX.Y.Z` 版本。数字部分总长不超过 10 个字符，每段最多 4 位，不带前导零，不能为 0.0.0。群晖 `dsmBuild` 是独立递增的构建号，范围 1 到 2147483647。升级时必须大于上一版，不能每次都填 1。
2. 普通 `main` 推送的自动预演不读取发布变量，使用构建号 1 和标准群晖配置生成 `nas-status.json`，不生成已批准包。按下文从同一提交准备正式版评审；正式配置的 `version` 必须和标签一致，`source` 必须是完整提交 SHA，群晖填写另行核准的 `dsmBuild`。不要把上次的批准用于新提交。
3. 独立核对原生产品、图标、生命周期脚本和第三方许可。状态文件的 `reviews.dsm` 和 `reviews.qnap` 每个目标包含提案和相应原始 review.json 字节的 SHA-256；核对目标、版本、提交、源码树、可执行文件及各成员后填写对应的**评审文件**摘要，不是 ELF 摘要。飞牛 `reviews.fnos` 列出原生 amd64 归档和两张图标的 SHA-256。记录是待审证据，不是自动授权。
4. 将独立批准值写入下列 JSON（尖括号均替换）。用相同提交、版本和工具链重新运行；若输入变化，需重新审核。正式模式缺任何一项均失败，不以手工部署目录、空壳服务或同名文件补齐。预演不调用发布接口。

```json
{
  "version": "v1.2.3",
  "source": "<40位Git提交>",
  "dsmBuild": 1,
  "dsm": {"amd64": "<64位摘要>", "arm64": "<64位摘要>"},
  "vendor": {
    "repo": "<公开GitHub所有者/仓库>",
    "commit": "<已审核的40位提交>",
    "minimumQTS": "5.1.0"
  },
  "qnap": {
    "x86_64": "<64位摘要>", "arm_64": "<64位摘要>",
    "lifecycleReviewed": true
  },
  "fnos": {
    "archive": "<64位摘要>", "small": "<64位摘要>", "large": "<64位摘要>",
    "allowUnsigned": true
  }
}
```

`fnos.allowUnsigned` 只在未签名版本里填写。从 `scripts/release-downloads.py` 的 `fnos_signed` 列出的版本起，飞牛包带开发者签名，产物名为 `Happy-X.Y.Z-x86.fpk`，`fnos` 里不能再有 `allowUnsigned`；签名用的是 `fnos-signing` 环境机密 `FNOS_DEVELOPER_KEY`（开发者私钥）和仓库里 `packaging/native/fnos/developer.crt`（公开证书，构建和收集两端都按它核对）。要发一个签名的版本，把版本号加进 `fnos_signed`。

## 产物边界

- 群晖：DSM 7.0-40314 起的 x86_64 和 armv8 SPK，附 `dsm-pair.json`。
- 威联通：[QDK 2.5.4](https://github.com/qnap-dev/QDK/releases/tag/v2.5.4) 固定 amd64 deb 摘要，制作 x86_64 和 arm_64 的**仅限全新安装、未签名** QPKG，附 `qnap-pair.json`。上述最低 QTS 仅为示例。公开 vendor 仓库根目录需有经审核的 `Happy.sh`、`package_routines`、`THIRD_PARTY_NOTICES.md`，由原生生产器附加运行库许可。须先确认有实际受管的非 root 进程及可靠启动、停止、卸载和数据保留能力，才能批准生命周期。仓库内的私有 actor 不是 App Center 服务，不能代替上述输入。无合格服务时保留阻断，不能仅为构建通过而勾选审核。
- 飞牛：只支持 x86 的 `Happy-X.Y.Z-x86-unsigned.fpk` 或签名版的 `Happy-X.Y.Z-x86.fpk`，以及 `Happy.lock.json` 和 `fnos.json`。默认从[飞牛官网下载](https://static2.fnnas.com/fnpack/fnpack-1.3.4-linux-amd64) fnpack 1.3.4 Linux amd64；需要镜像时可选填 `fnpackURL`（fnnas.com 子域或 github.com，不能含查询参数）。两者均须通过构建脚本固定的 SHA-256 验证。未签名版本执行 `--nosign`，并只在允许分发明确标注的未签名包时设置 `allowUnsigned`；签名版本用开发者私钥和仓库里批准的证书执行 `--key`/`--cert`，收集时核对包内证书、覆盖全部成员的 `checksums.json` 和 `signature.json` 的结构，RSA 验签由 fnOS 在安装时完成。
- 下载后保留每个平台的原始文件名及回执，按同一版本发布的校验清单核对。回执里的构建机路径是历史元数据，不应在本机直接使用。构建回读不代表已经过目标设备安装或升级验证。

## 下载预演材料并离线核对

从同一次预演下载原生构建工件和 NAS 工件，分别解压到下例的 `desktop/` 和 `nas/`。前者至少保留 `desktop.json` 和两份 `happy-native-vX.Y.Z-linux-*.tar.gz`，后者保留 `nas-status.json`。在对应提交的干净检出目录运行，使用 Linux、Python 3.11+ 和 Pillow。以下 `$REVIEW` 为仓库外本人所有、权限 0700 的绝对路径，输入文件不能被其他用户写入，不能使用链接。输出目录必须不存在。

```sh
/usr/bin/python3 -IB scripts/review-release-nas.py --version v1.2.3 \
  --desktop "$REVIEW/desktop" --nas "$REVIEW/nas" --output "$REVIEW/inspect"
```

命令核对当前提交及源码树、版本、两个原生归档、内嵌 ELF 架构和摘要、DSM 构建号与评审清单、飞牛归档及图标摘要。只在核对一致时写出两个原始评审文件（`amd64-review.json`、`arm64-review.json`）及四张实际使用的 PNG，供检查和单独计算 SHA-256。除单独准备正式 DSM 目标外，命令还会在临时目录重建飞牛工程，逐项核对程序、控制脚本、图标和许可文件的内容摘要、大小及权限，核对通过后额外写出 `Happy.lock.json`。飞牛待审核时须有预演中的内嵌清单；已打包时须将同次构建的原始 `Happy.lock.json` 放在 `nas-status.json` 旁，核对清单并不验证 FPK 本身。缺少清单的早期预演不能用于该联合复核。图标在预演时以固定名称放入状态文件，每张最多 128 KiB；不会作为额外的 Release 下载项。正式发布的状态文件不附图标。

输出的 `unapproved` 只是待核对的摘要，不是发布授权。仍需独立审查脚本、载荷、许可和图标，再按上方配置填写。此命令不运行包内程序，不下载 fnpack，不替你允许未签名分发，也不审核威联通服务。

## 用普通推送生成指定版本的预演

如果需要核对飞牛**拟发布版本**的包清单和控制脚本，给本次普通 `main`
推送的最后一个提交添加下面这一独立行，把值替换为拟发布的准确版本：

```text
Happy-Preview-Version: v1.2.3
```

预演只读取本次推送的完整 HEAD 提交消息，不读取旧提交或仓库变量。
没有这行时沿用自动预演标签。重复、格式不合法或无法完整核对的选择会
停止预演，不会被当作默认值。推送后，从**同一个**自动预演运行下载原生
和 NAS 工件，用上文离线命令核对该版本。

飞牛仍只生成待审的 amd64 原生归档和对应版本的 FPK 项目评审，不会
因此签名、获得批准、创建 Git 标签或发布。正式构建仍须重新比对独立
批准的归档和图标摘要；预演成功不保证正式构建字节与之相同。

## 用普通推送的预演准备群晖正式版本

自动预演的版本标签和构建号不是正式发行版本。用同一次、同一提交的
原生和 NAS 预演工件，先核对下载来源，再明确指定正式 Git 标签和 DSM
构建号。不需要手动运行工作流。这里的 `PREVIEW_TAG` 是工件中的预演标签，
不是拟发布的 `DSM_RELEASE_TAG`；如要升级，`DSM_RELEASE_BUILD` 必须由
审核者确认大于已安装版本的构建号。

```sh
/usr/bin/python3 -IB scripts/review-release-nas.py --version "$PREVIEW_TAG" \
  --desktop "$REVIEW/desktop" --nas "$REVIEW/nas" --output "$REVIEW/dsm-target" \
  --dsm-release-tag "$DSM_RELEASE_TAG" --dsm-release-build "$DSM_RELEASE_BUILD"
```

命令先核验原预演的两份原生 ELF、图标和评审文件，再按正式目标重新生成
两种架构的 SPK，在私有临时目录读回成员和版本绑定的开停机、升级脚本。
输出目录只有新评审 JSON 和图标；不留可安装包。输出的 `unapproved` 内
`candidateSPKs` 只供对照，不是签名或批准。不要把整个输出写入仓库变量；
独立复核后才填写本次正式版的 DSM 评审摘要，正式构建仍会重新核对。
飞牛和威联通必须各自获取正式目标的审核材料，不能借用这组摘要。

## 群晖：按版本选择暂存媒体只读核对

默认包不携带暂存媒体核对工具。若需要在旧安装上由原主在线核对已暂存的 V2 媒体副本，下载同一次普通推送的两个预演工件。在上文明确设置 `--dsm-release-tag` 和 `--dsm-release-build` 的离线命令追加 `--dsm-release-stage-readback`。它先逐项核对原标准预演，再用同一提交、两份已核对的原生 ELF 及图标重新组装并读回两种正式候选。仍只保留待评审 JSON 和图标，不产出安装包、不授权。不要对标准预演使用 `--stage-readback`；它只用于校验已含该配置的预演。使用与预演一致的 Python 和压缩库；结果不一致时不得沿用原摘要。

核对后在正式版 `HAPPY_NAS_APPROVALS` 顶层添加 `"dsmReadback": "staged-media-v2-read-only"`，再填写本次独立批准的两个 `dsm` 摘要。普通包与只读核对包不能共用评审摘要。文件名不变，同一已发布版本不能更换包。手工准备、构建或重建时，`packaging/native/synology/prepare-pair.py` 和 `build-pair.py` 必须同样显式加 `--stage-readback`。

此选项只随包提供七份只读核对工具，不会安装系统授权或自动启用核对。运行还须由管理员独立审核并配置 [核对计划](../scripts/prepare-dsm-readback-plan.py) 与系统保护的批准摘要，工具和解释器不能由应用账号写入。旧安装的原主需要重新通过本地密码验证，并在限时提示中确认。成功只表示本次核对一致（`checked: true, authorized: false`）；不会接管目标、写入原库、迁移账号或自动启动。核对编号、冷备份和暂存副本都不是迁移许可。
