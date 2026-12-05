# Happy 已授权文件夹 → OneDrive 单向补齐

此入口仅在已完成 OneDrive 只读连接及独立新建上传授权时启用，沿用其中的 OneDrive 目标范围；另外需要原生 HTTPS 下已登记的 Happy 本机文件夹。它不会读取服务器任意路径，也不会要求网盘全盘访问。

在 Happy 选一个已登记的本机文件夹，点击「核对这一文件夹」。只比较这一层的普通文件，最多 8 个非空文件、单个不超过 16 MiB、总计不超过 32 MiB；不递归子目录，不触及回收站。预览记录来源和目标、文件名、字节大小、SHA-256、拟新建／相同跳过／同名冲突。预览只向网盘请求读取。

确认后再次核对同一管理员授权下的本机文件夹和每个文件的版本、字节数、摘要及归属。源文件已变化则要求重新预览，不能拿同名新文件代替。只新建缺失文件，绝不覆盖或删除；出现未知提交结果就停掉后续上传，本地保留结果与防重传记录。相同内容下次运行跳过；冲突仍需人工处理。两端没有跨服务原子事务，任何远端新同名由现有 OneDrive 的原子拒绝规则保留。

这是手动、一层目录、只新建的补齐，不是后台或双向同步，也不是其他品牌网盘的验收。微软真账号、NAS/OpenWrt 和自动同步另外验证。

验收：在隔离原生 Linux 的真实 Chromium 中，从原生 Happy 文件夹里点选指定子目录。先预览并变更来源，确认没有网盘写入；再重新选定同一目录，保存被批准的一个缺失文件并验证字节一致，同内容文件不写，异内容同名的远端原字节不变。重复确认第二轮，独立网盘服务记录零新增写请求。断开后重启，过去的连接不会再访问提供方。另有先前新建上传的同名竞态与丢回执不重传测试。

### Read-only batch download

In the OneDrive Personal panel, open an approved folder, select up to eight
files in that folder, and choose **Download selected files as ZIP**. The limit
is 16 MiB per file and 32 MiB total. Only ordinary files with a stable provider
revision can be selected. Changing folders or refreshing clears the selection.
The ZIP includes original filenames, lengths and SHA-256 hashes in
`manifest.json`. If a file changes, moves outside the selected folder, becomes
unavailable or fails to download, no partial ZIP is offered. The browser
checks the complete archive digest before saving it. Only Microsoft provides
the reading grant; the folder limit is enforced by Happy and not by Microsoft's
account-level Files.Read scope. Disconnect/restart requires a new connection.
