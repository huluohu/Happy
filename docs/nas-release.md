# NAS 原生包发布配置

GitHub Actions 使用本次版本的 Linux 原生构建，不另编译、不部署设备。只把可公开的配置放进仓库变量 `HAPPY_NAS_APPROVALS`，不要放账号、令牌、带签名的 URL、证书或私钥。限制变量编辑权限和发布标签写入权限，审核人与提交者分开。此流程不生成签名，不向应用商店提交。

## 先预演，再批准同一提交

1. 选定 `vX.Y.Z` 版本。数字部分总长不超过 10 个字符，每段最多 4 位，不带前导零，不能为 0.0.0。群晖 `dsmBuild` 是独立递增的构建号，范围 1 到 2147483647。升级时必须大于上一版，不能每次都填 1。
2. 首次可不设变量，预演按构建号 1 生成 `nas-status.json`。后续先仅配置 `version`、`source`、`dsmBuild`，如有威联通输入则同时配置 `vendor`。版本必须和本次标签一致，源码必须是已检出的完整提交 SHA。预演只生成待审材料及已批准的包，未批准项列在 `blocked`。不要把上次的批准用于新提交。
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
    "fnpackURL": "<公开HTTPS下载地址>",
    "allowUnsigned": true
  }
}
```

## 产物边界

- 群晖：DSM 7.0-40314 起的 x86_64 和 armv8 SPK，附 `dsm-pair.json`。
- 威联通：[QDK 2.5.4](https://github.com/qnap-dev/QDK/releases/tag/v2.5.4) 固定 amd64 deb 摘要，制作 x86_64 和 arm_64 的**仅限全新安装、未签名** QPKG，附 `qnap-pair.json`。上述最低 QTS 仅为示例。公开 vendor 仓库根目录需有经审核的 `Happy.sh`、`package_routines`、`THIRD_PARTY_NOTICES.md`，由原生生产器附加运行库许可。须先确认有实际受管的非 root 进程及可靠启动、停止、卸载和数据保留能力，才能批准生命周期。仓库内的私有 actor 不是 App Center 服务，不能代替上述输入。无合格服务时保留阻断，不能仅为构建通过而勾选审核。
- 飞牛：只支持 x86 的 `Happy-X.Y.Z-x86-unsigned.fpk`、`Happy.lock.json` 和 `fnos.json`。提供 [fnpack](https://developer.fnnas.com/docs/cli/fnpack/) 1.3.4 Linux amd64 原始可执行文件的公开 HTTPS 地址（fnnas.com 子域或 github.com，不能含查询参数）。下载后按生产器内固定 SHA-256 验证，再执行 `--nosign`。只在允许分发明确标注的未签名包时设置 `allowUnsigned`。这不是厂商签名版。
- 下载后保留每个平台的原始文件名及回执，按同一版本发布的校验清单核对。回执里的构建机路径是历史元数据，不应在本机直接使用。构建回读不代表已经过目标设备安装或升级验证。

## 下载预演材料并离线核对

从同一次预演下载原生构建工件和 NAS 工件，分别解压到下例的 `desktop/` 和 `nas/`。前者至少保留 `desktop.json` 和两份 `happy-native-vX.Y.Z-linux-*.tar.gz`，后者保留 `nas-status.json`。在对应提交的干净检出目录运行，使用 Linux、Python 3.11+ 和 Pillow。以下 `$REVIEW` 为仓库外本人所有、权限 0700 的绝对路径，输入文件不能被其他用户写入，不能使用链接。输出目录必须不存在。

```sh
/usr/bin/python3 -IB scripts/review-release-nas.py --version v1.2.3 \
  --desktop "$REVIEW/desktop" --nas "$REVIEW/nas" --output "$REVIEW/inspect"
```

命令核对当前提交及源码树、版本、两个原生归档、内嵌 ELF 架构和摘要、DSM 构建号与评审清单、飞牛归档及图标摘要。只在核对一致时写出两个原始评审文件（`amd64-review.json`、`arm64-review.json`）及四张实际使用的 PNG，供检查和单独计算 SHA-256。图标在预演时以固定名称放入状态文件，每张最多 128 KiB；不会作为额外的 Release 下载项。正式发布的状态文件不附图标。

输出的 `unapproved` 只是待核对的摘要，不是发布授权。仍需独立审查脚本、载荷、许可和图标，再按上方配置填写。此命令不运行包内程序，不下载 fnpack，不替你允许未签名分发，也不审核威联通服务。
