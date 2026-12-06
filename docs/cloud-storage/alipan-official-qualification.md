# 阿里云盘个人版：正式接入验收边界

**当前版本新增默认关闭的 [正式接口只读配置](alipan-open-read.md)；已用自建服务验证协议流程，真实应用资格和正式联通仍未验收。** 本文记录正式运行前要取得和验证的证据，不要求使用者提供测试账号，不包含令牌、客户端密钥或借用其他应用的办法。

## 目前能确定的事

- [阿里云盘官方 SDK](https://alibaba.github.io/aliyunpan-ios-sdk/)公开了应用 ID、权限范围、扫码／PKCE 授权及文件操作。[官方用户接口](https://alibaba.github.io/aliyunpan-android-sdk/opensdk/com.alicloud.databox.opensdk.scope/-aliyunpan-user-scope/index.html)可查询用户权限和网盘信息。资料有文件权限举例，但不能把整盘权限当作服务商保证的指定文件夹权限。
- [个人版开放平台开发者协议](https://terms.alicdn.com/legal-agreement/terms/c_end_product_protocol/20230417091441833/20230417091441833.html)说明开发者入驻需审核，实际能力以获准权限为准。[官方第三方应用目录](https://www.aliyundrive.com/download/externalApplications)列出 Linux／私有局域网场景的先例，不能外推到 Happy 的应用资格或持续后台同步。
- Happy 的目标形态是自托管 Linux 原生或 Compose，浏览器管理页面，由操作人明确授权。文件管理运行在哪台机器，以及 OAuth/扫码获准在哪里运行，是两项独立判定。阿里云的企业 PDS 产品不是个人版开放平台，也不作为替代证据。

## 按阶段开启，逐条验收

| 阶段 | 正式启用前所需的证据 | 缺证据时 |
|---|---|---|
| 应用与授权 | Happy 应用正式获准的使用范围、授权位置与回调配置；授权身份、实际权限及 drive 绑定可核对 | 不启用正式接口；隔离配置、其他应用 ID 与公开中转不能替代 |
| 只读 | 先确认获准 API 与下载来源，逐页检查目录和文件身份；服务商权限若覆盖整盘，Happy 另行限制到指定目录并拒绝越界及未获准跳转 | 不向未批准的地址连接，不提供浏览／下载 |
| 写入 | 写范围明确获准；上传分片和下载来源分开，确认后只补缺件、同名不覆盖；结果不明只核对原对象 | 保持写入关闭，不自动重传 |
| 定时任务 | 独立确认是否允许后台调用、授权寿命、限流及续期。断开、到期或重启不恢复旧授权和任务 | 只提供已获准的显式操作；不启用正式后台同步或自动续期 |
| 部署 | 原生、Compose 分开在实际支持环境验证：默认关闭、按获准网段和运行方式配置、凭据不进入镜像或数据归档、升级与独立冷恢复保持边界 | 便携 Linux 或自建流程通过均不能算正式 Compose 安装通过 |

现有写入隔离功能只连接明确登记的本机测试服务；正式接口配置独立且仅只读。资格未核验时不启用任何正式来源，也不借用第三方公共 OAuth 或走未公开接口。

## 正式写入不能从隔离结果推定

[官方创建接口](https://github.com/alibaba/aliyunpan-ios-sdk/blob/main/Sources/AliyunpanSDK/AliyunpanScope/File/CreateFile.swift)公开了 `check_name_mode=refuse`、`exist` 和 `rapid_upload`。但 SDK 的字段定义无法证明两个客户端同时创建同名对象时的原子性，也不能在创建应答丢失时恢复文件身份。不能凭重新列目录、同名文件或内容一致推断是本次写入。现有资格证据不足，`alipan-open` 保持只读。

[官方分片列表](https://github.com/alibaba/aliyunpan-ios-sdk/blob/main/Sources/AliyunpanSDK/AliyunpanScope/File/ListUploadedParts.swift)提供分片信息与分页标记；[完成接口](https://github.com/alibaba/aliyunpan-ios-sdk/blob/main/Sources/AliyunpanSDK/AliyunpanScope/File/CompleteUpload.swift)使用 drive、文件和上传会话 ID。隔离配置采用提交前逐页核对分片回执，不把这一核对当作可续传证明。正式写入仍须独立核实上传签名目的地、并发禁止覆盖语义、权限、回执字段和异常状态；没有证据不得自动写入或重传。
