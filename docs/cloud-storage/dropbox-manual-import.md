# Dropbox：导入所选文件到 Happy

在 HTTPS 管理台授权 Dropbox 应用并打开已指定的目录。勾选普通文件，点「将所选存入 Happy」，选择已经登记的本机目录，预览后确认。每批至多 8 个文件、单件 16 MiB、合计 32 MiB。只有已登记的 Happy 文件库会写入，不申请 Dropbox 写权限，也不改变网盘文件。

每次预览绑定当前 Happy 管理员、Dropbox 会话、源文件版本及目标目录版本，不能改目标或重放确认。重复导入时已存在或在回收站的同名物件不覆盖；如果来源重名，冲突项都不写入。源文件在预览后移出目录、发生版本变化或撤销读取时拒绝导入。已成功的文件保留；回执逐项显示状态与本机 SHA-256，不能把部分导入当整批成功。

在真实 Chromium 与自有 Dropbox 协议样例中验证了两个文件精确写入、变更文件不取正文、重复不读不写、断开后重开 Happy 仍能以原管理员读回本机文件且不重用网盘授权。不是 Dropbox 真账号互通或自动／双向同步。

参考 [Dropbox API](https://www.dropbox.com/developers/documentation/http/documentation) 和 [Dropbox 内容摘要](https://www.dropbox.com/developers/reference/content-hash)。
