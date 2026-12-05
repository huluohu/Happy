# Google Drive：手动上传一个普通文件（原生试装）

这是 Linux 原生 HTTPS 试装功能，不是 Docker、后台同步、双向同步或覆盖更新。默认关闭。只有本地管理员可以使用。先按既有 Google Picker 官方 OAuth 配置设定固定文件夹 ID，再显式配置 `HAPPY_GOOGLE_DRIVE_UPLOAD_JOURNAL_DIR`，指定 Happy 账号独占、权限 0700、无符号链接、位于 Happy 数据目录外的绝对目录。应用密钥也应保存在数据目录外。不要删除、更换、回滚或共享上传记录目录，否则记录无法阻止重复操作。

1. 在同机 HTTPS 管理台授权 Google Drive，通过 Picker 选择管理员预先配置的目录。
2. 点「上传普通文件到 Google Drive」，选择一个 1 字节至 16 MiB 的本机普通文件。预览核对文件名、目标文件夹和 SHA-256，此时不会请求上传。
3. 点「确认上传到此目录」。Happy 仅调用 Drive 新建接口，不修改或删除已有文件。当前授权视图中有同名项时会拒绝创建。授权视图不是整个目录，不能保证第三方或不可见同名项不存在。
4. 只有按固定文件 ID 读取，并验证仍在指定目录、文件名和字节摘要都一致时，才显示成功。网络断开或服务商没有明确回执时，点「核对以前的上传」，选择同一个未修改的本机文件，核对只读取该次记录，不再上传。断开后如需核对必须重新授权。
5. 同一个目录和文件名的本地记录仍在时，不会自动重传，也不能通过修改同名文件或大小写绕过。运营备份须独立保留该记录目录及私有权限，不把记录混入 Happy 常规数据备份。

使用 Google Drive API 的[预发文件 ID](https://developers.google.com/workspace/drive/api/guides/manage-uploads#use_a_pre-generated_id_to_upload_files)核对一次上传。它不提供按文件名的新建唯一性保证。Google Docs、Sheets、Slides 文档转换和同步不在本功能范围；真实 Google 应用和账号互通需另验。
