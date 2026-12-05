# WebDAV：用独立只读账号分享私有文件
在「WebDAV → 初始化新私有资源」填写能写入的业务账号，每行一个。可在「只读账号」内按
`只读账号=写入账号` 填写，每行一对。例如可为写入账号 `documents` 增加 `reviewer=documents`。
把文件交给读者之前，核对并批准预览中每一对账号：这会分享**所指定写入账号的整个目录**，不是单个文件。
同一资源最多八个账号（两种角色合计）。未指定只读账号时，原有每账号独立目录不变。
这项授权在创建新资源时确定，不在已有目录上补授权，不会合并账户或搬移磁盘上的文件。

先登记资源，再配置并审核 HTTPS 监听及该服务的业务凭据，为每个账号设置自己的密码。
包括经 Unicode 规范化后相同的密码在内，只读账号与本服务其他账号共用密码会被拒绝。
不需要、也不要交出大喜管理账号或写入方的密码。用只读账号连接该 WebDAV 地址可以浏览、下载，
但不能上传、改名、删除、修改属性或加锁，也不能读取另一个未授权账号的数据。

要撤销访问，使用该服务的既有凭据替换流程，移除只读账号而保留其他需要的账号。
移除写入账号也会撤销所有指向它的只读账号。撤销后，重新加入同名账号不会恢复原授权。
撤销不会抹除已下载的文件。旧版大喜不识别带只读绑定的资源配置；升级前保存独立备份。

冷恢复 WebDAV 资源时，遵循单资源恢复流程，并在新部署中重新登记原来的 TLS 和业务凭据。
只读账号仍指向原来批准的目录，不会因恢复而获得写权限。凭据本身不在恢复副本里。

开发验收可在 Linux 用 `HAPPY_WEBDAV_SHARE_STOCK_CURL=1 go test ./cmd/happy -run TestNativeWebDAVPublisherAndIndependentReadOnlyClient -count=1`：
启动独立大喜进程，在实际管理端完成审批，再用系统 curl 独立验证相同目录的版本、下载内容、写入拒绝及撤销。
仅回环、独立测试 CA 和临时数据，不代表已在实际 NAS、Windows 或 Finder 验收。


## 用 rclone 下载只读分享

在读者的 rclone 配置里新建一个 WebDAV 远端，地址填已批准的完整 HTTPS WebDAV 地址，
类型选通用 WebDAV（other），填写独立的只读账号，而不是管理账号。若服务由私有 CA
签发，使用通过独立途径取得的 CA 文件，不关闭证书校验。先检查目录，再复制到新的本地目录：

```sh
rclone --ca-cert /path/to/trusted-ca.pem lsjson happy-share:
rclone --ca-cert /path/to/trusted-ca.pem copy happy-share: ./happy-share-copy
```

独立 Linux rclone 1.60.1-DEV 已通过目录浏览、逐字节下载、含中文与空格路径的递归下载，
以及 403 拒绝写入、撤销和重新加入同名账号仍返回 401。另一账号仍看不到共享目录。
测试使用独立的原生 Happy 进程和本机验证用 CA，仅限回环；这不是外部网盘接入、NAS、
Windows 或 Finder 验收，也不代表 Happy 能将任意 WebDAV 远端当作安全的同步写入目标。
复跑前述原生用例附加 `HAPPY_WEBDAV_SHARE_STOCK_RCLONE=/absolute/path/to/rclone`。
