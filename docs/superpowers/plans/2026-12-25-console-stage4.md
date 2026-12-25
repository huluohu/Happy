# 新控制台第四期（文件组）实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 设计文档第 8 节分期的第四期——文件组六个页面迁入新控制台：文件管理、WebDAV、FTP、SMB、Rclone、存储；含访客分享页；旧控制台在 `/legacy/` 照常可用；每页六语言、真浏览器核对。

**Architecture:** 沿用第二、三期的共享地基（通用预览—确认—执行、`useServices`、可排序表格、`AppDialog`/`AppTextarea`/`ChangeReviewDialog`、会话双戳）。页面放 `features/files/`。文件管理的传输（上传/下载）按接口梳理结论处理编码与大小。

**Tech Stack:** 同第三期。

**Spec:** `docs/superpowers/specs/2026-12-23-frontend-redesign-design.md` 第 6 节信息架构（文件组）、第 8 节分期。

## Global Constraints

- 与第三期相同：真浏览器核对每页；六语言键集合一致；每个提交单独可构建、测试通过；提交到 `handoff-execution`，不推送（发布另在收尾任务统一处理）。
- 服务类页面（WebDAV/FTP/SMB/Rclone）的增改走各自的预览—确认—执行或通用合同；payload 保留本页不编辑的 stored 字段。
- 布局三规则继续适用；每页 390 与 900–1300 宽度核对。

## Tasks

### Task 1: 存储页

`/files/storage`。文件夹库、配额、介质根、容量（`/api/storage/capacity`）；以接口梳理结论为准。

### Task 2: 文件管理页

`/files/files`。浏览、上传/下载、新建目录、重命名/删除、快照与配额；访客分享页挂在其分享动作上。

### Task 3: WebDAV 页

`/files/webdav`。初始化与读者授权流（`/api/webdav/*`）。

### Task 4: SMB 页

`/files/smb`。setup/status/retire 流。

### Task 5: FTP 页

`/files/ftp`。服务配置与状态。

### Task 6: Rclone 页

`/files/rclone`。capability/preview/execute/receipt/progress/cancel/reconcile/download。

### Task 7: 收尾

总览与侧栏核对、文档核对、重建本地容器、按前几期的方式记录验收。

---

**实现说明**：随各任务完成回填（接口形状、真浏览器发现、验收记录）。
