# SMB3 本地共享配置预览

这是只读配置生成器，不是 Happy 的 SMB 服务入口。不会启动 Samba、建用户、传出文件或修改系统。配置只允许本机回环、SMB3、签名强制、单个已知用户、禁访客、只读共享并禁跟随符号链接。参数只接受普通、完整路径以及明确的高位端口。不要用任意 smb.conf 片段来覆盖这些限制。

先由当前本机操作员准备两棵独立的私有目录（0700），一个只放主动选定的共享文件，另一个包含同模式的 `pid`、`cache`、`state`、`lock`、`private`、`ipc` 六个目录。目录路径须是实际绝对路径，不含符号链接。共享系统用户名需预先由有权限的操作员设置，不能是 root、guest 或 nobody。Happy 不处理 SMB 密码。

```sh
umask 077
happy smb-config-preview --share-dir=/private/share --state-dir=/private/runtime --username=local-user --port=14445
```

输出只是一份候选配置。检查结果不等于签名握手、账号登录、文件读取、写入拒绝或 Docker/NAS 资格。此模式不打开局域网或公网监听。

另有 [本机 SMB 只读服务](smb-local-serve.md) 可运行。它不使用此 Samba 草稿配置。
