# 百度网盘原生启用、只读试用与退回

仅适用于在 Linux 便携包中直接运行 `happy`，并在同一台设备用系统浏览器完成百度官方目录授权。Linux systemd 安装器没有启用此配置的受管入口。原生 Happy 须绑定明确的 IPv4 回环地址，用 HTTPS 管理并已经登记本机管理员。正式使用需有百度审核通过的自有应用，按 [百度 SDK](https://github.com/baidu-netdisk/baidu-drive-sdk-go/blob/343069e9af8fef055da425b513cbbde6dcd99086/README.md#认证-auth) 登记完全一致的回环回调。不适用于不在同一设备的远程浏览器、把回调端口对局域网公开、普通容器公开回调或复制凭据。

## 首次启用

原生部署不必新增卷。可在既有持久盘上给 Happy 数据、百度私有配置和上传记录各用一个互不包含的目录。管理台负责目录授权、配对及任务；应用注册和私有密钥仍需在首次启用时提供，不能在管理台录入。重启后即使仍使用原配置，也不会继续之前待确认的回调或自动启动定时任务。

1. 在 Happy 正常数据目录之外创建仅运行用户可进入的配置目录（权限 0700）。将已获批应用密钥放在该目录下单独的 0600 文件；不要把密钥放在命令行、聊天、环境变量、普通数据备份或 Git。配置文件也使用 0600；下列路径必须替换成机器上的绝对无符号链接路径。
2. 创建版本为 1 的配置如下。先不设置上传记录，接入界面只能浏览、下载、存入 Happy 和定时导入。百度授权凭据的权限定义与 Happy 执行的动作不同；本配置不启用任何百度上传入口。

~~~json
{
  "version": 1,
  "clientId": "YOUR_APPROVED_APPLICATION_ID",
  "clientSecretFile": "/path/to/private/baidu.secret",
  "folder": "/Happy测试目录",
  "callback": "http://127.0.0.1:8902/baidu/oauth"
}
~~~

3. 保持原有的原生 HTTPS 参数、服务账号和数据目录，只给 Happy 增加 `--baidu-profile=/path/to/private/baidu.json`。不要再设置旧的 `HAPPY_BAIDU_NETDISK_*` 接入环境变量。回调端口必须与管理台不同，并在开始授权时可用。不应把旧实例和新实例同时跑在相同目录上。
4. 用原管理员登录，在同机浏览器选「准备目录授权」。到百度选择与配置完全一致的专用目录，然后回到 Happy 点「授权后完成连接」。如果在授权前刷新页面，原登录会话可以重新打开仍有效的授权链接，无需重新准备。Happy 在收到有效回调后立即关闭本机回调端口，不会在浏览器收到回执时就交换凭据。先验可独立核对字节的文件，再按需启用[定时导入](baidu-scheduled-import.md)。

## 可选启用上传

在 Linux 便携入口，只有确认应用和目录允许写入后，才同时配置 `uploadJournalDirectory`、`uploadJournalIdentity` 和 `uploadJournalFingerprint`。先停机，选定权威的最新上传记录目录。它应由同一系统账号独占（权限 0700），不能和密钥或数据目录重叠或使用符号链接。首次启用或从尚无标记的旧版本升级时，核对这是权威目录，再以运行用户生成随机标识，在该目录**仅创建一次** `baidu-journal.identity`（权限 0600，内容为 64 位小写十六进制加一个换行），把相同的一行去掉换行填入私有配置的 `uploadJournalIdentity`。例如，仅在确认的原记录目录中执行：

~~~sh
(umask 077; set -C; openssl rand -hex 32 > /path/to/separate/baidu-journal/baidu-journal.identity)
~~~

已有标记不得覆盖。在已停机且确认是最新、权威的原记录目录后，以同一个运行账号执行
`happy baidu-upload-journal --fingerprint /path/to/separate/baidu-journal`，把输出填入 `uploadJournalFingerprint`，与私有配置单独保留。命令不会写入或重新标记目录。已经使用旧版写入配置的安装也需要这一步；不能确认原目录时，移除三个写入选项，以只读启动。使用旧环境变量配置时，对应的新增字段为 `HAPPY_BAIDU_NETDISK_UPLOAD_JOURNAL_FINGERPRINT`。

指纹校验目录的设备、文件系统目录身份及原标记。目录副本即使放回同一路径、具有同样的权限且包含同一标记，也不恢复写权限。实际运行中如果原记录目录被更换，现有读取仍可用，但手动上传和补齐不再发起下一步传输。如果原卷身份改变，使用只读恢复并先核对云端状态；不要为过关而给旧副本重新生成指纹。这一检查不能识别人为把旧记录直接覆盖进同一个原目录，因此升级与恢复必须保留其最新完整内容，不在两个实例间共用。详见[手动上传](baidu-manual-upload.md)。

## 停用与回退

先断开百度并停止 Happy，再移除 `--baidu-profile`，保持原数据目录启动。原管理员与已导入文件不变，百度入口不再启用；密钥和上传记录仍在原处。需要回到旧二进制时，先确认命令行已移除该旧版不认识的参数；不要为恢复百度连接而还原旧上传历史。任何网络授权在进程重启后都需重新完成，不从磁盘读取旧凭据。需要同时撤销百度侧授权时，由账号所有人按[百度官方说明](https://help.baidu.com/question?class=0&id=1002110&prod_id=257)操作。

这套配置不证明真实百度应用已审核、实际 CDN 可用或 NAS/软路由兼容。测试用应用身份只用于断网/隔离演练，不能当生产凭据。

## 冷备和恢复

停止 Happy 后，把整个正常数据目录备份到一个私有位置。恢复时使用对应版本的便携二进制和另一个私有数据目录；不要覆盖在运行实例，也不要在不同实例间共用上传记录。验证副本时先不带 `--baidu-profile`，登录原管理员并下载本地文件核对内容，不用触发任何网盘请求。

如果原上传记录不可用，只配置目录授权，不配置三个上传记录字段。原管理员登录后，可在百度网盘面板看到上次保存的本地／远端目录名称和只读恢复提示。不需要先连接百度。这个界面不允许使用、修改或移除保存的配对，也不会启动定时双向补齐；本地文件可独立核对。保留原绑定，不能为了恢复写入而给记录副本重新生成指纹。

如果准备恢复的上传没有收到回执，可先在只读配置下重新授权同一个目录，从「核对网盘上的同名文件」选电脑里的原文件，一次最多选 8 个，每个最多 16 MiB，合计最多 64 MiB。如果恢复副本含有已保存的目录配对，Happy 会先核对当前授权是否来自原应用、原百度账号和原目录。无法确认时，不读取该目录的文件，也不出具核对结果。浏览器计算 SHA-256，只把名称、大小和摘要交给 Happy；Happy 只在授权目录读同名文件并核对摘要，所选文件的目录记录前后不一致，整批都不确认结果。「同名同内容」只说明当前可见文件内容一致，不说明是哪次操作产生的；「授权范围内未看到」也不代表文件不存在。这一步不会恢复写入权限，不修改本机上传记录，也不允许重传。

普通数据备份不包含百度配置、应用密钥、上传记录或旧授权。确认生产原实例已停止后，正式切换可使用原私有配置和独立保管的**最新**上传记录；不能从旧副本还原上传记录。若无法确认之前是否已提交上传，先保持上传关闭、启用只读配置核对，不将旧任务重投。重连必须从同机浏览器重新授权；之前的定时导入不会自动恢复。

定时传回百度请见[手动上传与定时上传](baidu-manual-upload.md)。

功能详情见[目录对比](baidu-directory-compare.md)和[仅补齐缺失文件](baidu-one-way-fill.md)。

## 不依赖真实账号的联合验收

开发环境可用 `scripts/interop/baidu/owned-lifecycle.sh /绝对路径/chromium` 运行一轮联合验收。连接的是仅对本机测试开放的百度协议样例，使用每轮独立生成的测试 CA 和合成授权。实际 Happy 面板在 Chromium 中完成同机回调、定时导入、批准上传、断开和重启后重授权，也检查分页鉴权失败和提交回执丢失。可在命令前分别设置 `HAPPY_TEST_BAIDU_EARLY_WRITE=lost` 或 `HAPPY_TEST_BAIDU_EARLY_WRITE=instant`，补验第一步已经创建、但响应丢失或未返回可核对 ID 的情况。这两种情况都不得发送分片或最终创建，也不得在重新授权后重投。该测试无需真实百度账号或密钥，不访问百度正式服务；它不能证明真实应用资格、官方线上接口、会员限制、跨设备回调或实际 NAS 兼容。

在仓库根目录用项目指定版本的 Node.js 和 npm 运行 `make web`，生成 `web/dist` 后，另可运行 `sh scripts/interop/baidu/scheduled-upload-grant-loss.sh /绝对路径/chromium`。请使用 `chromium --version` 能正常执行的浏览器。它只使用同一个本机合成服务，模拟定时上传已在网盘完成、核对时授权已失效；验证面板保留待核对记录、要求重新授权，且不会重投原文件。

另见[双向补齐](baidu-two-way-fill.md)，用于同一对目录的单次确认补齐。

## Linux 容器只读回调（实验入口）

仅在同一台 Linux Docker 主机上的浏览器中使用。新入口以主机的
`127.0.0.1` 接收固定回调，经专用 Unix 套接字传入 Happy。回调不通过 Docker
端口映射，不使用 host 网络，也不经过管理台或反向代理。

这套只读配置已在隔离 Linux x86-64（Docker Engine 28.5.2、Compose 2.40.3）用实际
Chromium 和自建服务验证：本机授权与目录浏览、容器异常退出后重新授权，以及从原生备份
恢复到新的 Docker 数据卷。原账号和文件保留，旧授权和任务不会恢复。未测试百度正式服务、
Docker 内写入或 NAS；不要把这个试用入口当作生产写入方案。

- 单独准备一个在 Docker 主机上由 UID 10001 独占、权限为 0700 的目录，作为
  `HAPPY_BAIDU_RELAY_DIR`。不能放在数据卷或配置目录内，也不要挂载给其他服务。
  主机回调助手与容器 Happy 必须使用同一个实际 Linux UID；拒绝 root、符号链接和不同 UID。此配置未验收 Docker 用户命名空间重映射或 Docker Desktop。
- 只读、手动上传和定时补齐三种百度配置都将主机上的 `HAPPY_REGIONAL_INPUT` 目录
  只读挂载到容器的 `/run/happy-cloud`。首次切换前，确认该目录已存在、由 UID 10001
  独占（0700），且与应用数据、文件库、回调目录和上传记录分开。逐项核对：
  - `management-tls.json`：管理台启动读取的原有 HTTPS 证书及私钥配置（0600），证书须适用于 `localhost`。
  - `ca.pem`：健康检查使用的对应公开 CA 证书，不能放私钥。普通独立文件盘配置使用的
    `/var/lib/happy/management-ca.pem` 不会自动映射到 `/run/happy-cloud/ca.pem`。
  - `baidu.json` 和独立的应用密钥文件（均为 0600）：`clientSecretFile` 填容器内绝对路径，
    例如 `/run/happy-cloud/baidu.secret`，不是主机路径。

  若缺少原有材料或无法确认对应关系，先不要切换。不要重新生成密钥、覆盖已有文件或关闭证书验证。
- 固定回调必须用 `http://127.0.0.1:<端口>/<注册路径>`，不能用 `localhost`、外部地址或管理台端口。
  只读回调入口拒绝任何上传记录配置。
- 用同发行版 Happy Linux 二进制、以与容器相同的 UID 运行
  `happy baidu-callback-relay <主机上的专用目录> <完全一致的回调URL>`。
  Compose 只叠加 `docker/compose/source.yml` 与 `docker/compose/compat/baidu-local-relay.yml`，
  不要再叠加别的区域接入配置。未开始授权、断开或 Happy 重启后，旧授权不会恢复，须重新完成。主机助手只服务这个确切回调路径。
  独立恢复实例使用新的空回调目录；不要复用仍被运行实例占用的目录，也不要覆盖旧套接字。

如果容器意外退出，主机上的专用目录可能残留 `oauth.sock`。新实例只在持有独占锁、
确认原文件确为当前服务 UID 所有的私有套接字、且连接明确被拒绝后，才按原位置重新监听。
若已有实例仍在监听，或路径变成普通文件、链接、权限异常，Happy 会拒绝启动授权而不替换它。
`oauth.lock` 是同一目录内的持久锁文件；容器退出后系统释放锁，不要手工删除锁文件。
重启不会恢复旧授权；返回管理台后必须重新授权。

如需在同一 Docker 主机逐个上传缺失文件，见[独立的手动上传配置](baidu-compose-upload.md)。它不改变上述只读配置。

### 启动前核对百度管理网段

使用独立文件盘时，`happy` 可能继承 `happy_storage_management`，而不是百度覆盖文件定义的
`default`。若 `HAPPY_REGIONAL_MANAGEMENT_CIDR` 与所接网络的子网不一致，容器内的回环健康检查
可能通过，主机浏览器却打不开管理台。请在切换配置前用原项目的 Compose 客户端渲染并检查。
在仓库根目录用 Bash 运行，沿用原项目名和环境（包括原 `HAPPY_COMPOSE_MODE`）；下例只读，手动上传或定时补齐时
只把覆盖文件换成 `docker/compose/compat/baidu-manual-upload.yml` 或 `docker/compose/compat/baidu-sync.yml`。

使用独立文件盘时，请仅在本机核对渲染结果中的 `services.happy.volumes`，确认 `/var/lib/happy` 仍挂载原应用数据卷，
且 `/var/lib/happy-storage` 仍通过 `bind` 指向预期的独立文件目录。若只有应用数据卷，即使网段检查通过，也不算双盘验收通过。

```bash
(
  set -o pipefail
  docker compose --project-directory "$PWD" -f docker/compose/source.yml -f docker/compose/compat/baidu-local-relay.yml config --format json |
    python3 -IB docker/check-baidu-network.py
)
```

检查器只从标准输入读取渲染结果（最多 1 MiB），不读取配置目录或连接 Docker。不要把渲染结果
放进日志或发给别人。只有整条命令成功并输出 `baidu_management_subnet_matches`，才表示
管理网段一致，不代表服务、挂载或网盘授权已经可用。输出 `baidu_management_subnet_mismatch`
时先停下，沿用原存储管理子网（`HAPPY_STORAGE_SUBNET`，默认 `172.30.92.0/24`）设置
`HAPPY_REGIONAL_MANAGEMENT_CIDR` 后重新核对，不要扩大网段或另接网络。
`baidu_management_config_invalid` 表示不能识别上述配置，请核对基础文件、覆盖文件和输入格式。
