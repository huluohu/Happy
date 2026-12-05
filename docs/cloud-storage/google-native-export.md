# Google Drive 原生文档导出

在 Happy 的网盘页选定目录后，用官方 Google Picker 重新选择所需文件。刷新列表，当行出现「下载 (.docx/.xlsx/.pptx)」时即可导出。Google Docs、Sheets、Slides 分别转换为 Word、Excel、PowerPoint 格式。只有最近一次 Picker 明确选中的目录直属文件可以导出，旧授权文件不会开放该入口。导出不会改写 Google 文件，也不会自动写入 Happy 的共享文件库。

Happy 使用 [Google Drive files.export](https://developers.google.com/workspace/drive/api/reference/rest/v3/files/export) 和对应的[官方格式](https://developers.google.com/workspace/drive/api/guides/ref-export-formats)，维持当前的最小 drive.file 授权。每次转出前后核对文件 ID、名称、原生类型、所属目录、版本以及下载权限。当前上限为 10,000,000 字节。撤销会话或断开网盘后终止读取。Happy 只核查转换包的预期 Office 目录结构，不解压执行内容；本地 SHA-256 用来核对浏览器收到的转换包，不是 Google 源文档的摘要。快捷方式、其他原生文档格式、后台批量导出及自动同步不在此功能内。

本阶段以独立 TLS 供应商样例和真实 Chromium 验证三种结果的精确字节、旧授权和过期版本拒绝，以及断开后无供应商访问。尚未用真实 Google 账号、正式应用注册或实际 Google 转换服务验证。
