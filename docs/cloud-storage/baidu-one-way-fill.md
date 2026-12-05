# 百度网盘：把 Happy 目录的缺失文件手动补齐

只在管理员已完成同机固定目录授权并启用了百度写入时显示，不修改默认只读路径。选择已登记的 Happy Files 目录，预览来源、目标及每个文件的 SHA-256。一次至多 4 个文件，共 16 MiB，不递归子目录。只有当前授权范围内没看到且可上传的文件会成为待确认项；未看到不是全盘缺失证明。

确认后重新核对 Happy 来源与远端差异，任何内容或冲突状况变化都要求重新预览。相同文件跳过，已有同名保留原件，不在目标生成副本。另有旧尝试或结果不明时停止后续文件，哪些已核验、哪些未执行按文件显示。不会重试、不后台同步、不删除。

按百度官方 SDK 的[预创建](https://github.com/baidu-netdisk/baidu-drive-sdk-go/blob/343069e9af8fef055da425b513cbbde6dcd99086/baidudriver/api/upload_precreate.go)及[创建](https://github.com/baidu-netdisk/baidu-drive-sdk-go/blob/343069e9af8fef055da425b513cbbde6dcd99086/baidudriver/api/upload_create.go)接口，均显式使用不自动改名的冲突策略。仅将按远端返回 ID 读回、且路径、文件名、字节与来源一致的文件标记为已核对。真实百度账户仍需另行验收。
