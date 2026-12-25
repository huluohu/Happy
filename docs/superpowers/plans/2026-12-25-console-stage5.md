# 新控制台第五期（服务与设备）+ 第六期（自动化）实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 设计文档第 8 节分期的第五期与第六期——服务与设备四个页面（Docker、Web 终端、网络唤醒、DLNA）与自动化三个页面（计划任务、AI 助手、MCP）迁入新控制台；每页六语言、真浏览器核对。

**Architecture:** 沿用第二~四期的共享地基。页面放 `features/devices/`（服务与设备）与 `features/automation/`（自动化）。

**Spec:** `docs/superpowers/specs/2026-12-23-frontend-redesign-design.md` 第 6 节、第 8 节。

## Global Constraints

- 同第三、四期；每页六语言；提交到 `handoff-execution`，不推送。

## Tasks

### 第五期：服务与设备

### Task 1: Docker 页

`/devices/docker`（路由名 `docker`）。容器清单与操作。

**实现说明（2026-12-25，已完成）**：status 七端点模型（六语言）；启停经 review；blocked/restart_locked 如实禁用；历史列 receipts。

### Task 2: Web 终端页

`/devices/terminal`。终端会话的启动与承载方式以梳理结论为准（可能只是入口指引而非页面内嵌）。

### Task 3: WOL 页

`/devices/wol`（路由名 `wol`）。接口列表、发送预览→执行→结果。

**实现说明（2026-12-25，已完成）**：interfaces 五种不可用原因如实显示；send preview→review→execute→result→unknown-acknowledge（未知结果先确认才能再发）。WOL 配置（Spec kind wol）的编辑仍走旧控制台的通用合同，本页只做发送。

### Task 4: DLNA 页

`/devices/dlna`。状态与从已登记文件夹的分享。

### 第六期：自动化

### Task 5: 计划任务页

`/automation/schedules`。schedules 全族：清单、预览→执行、移除族。

### Task 6: AI 助手页

`/automation/assistant`。local 与 cloud 两个描述符族的入口。

### Task 7: MCP 页

`/automation/mcp`。授权清单与撤销/退役。

### Task 8: 收尾

验收走查、happy-local 重建、记录。

---

**接口梳理结论（2026-12-25，代理核对）**：
- 鉴权三层：WOL/计划任务/MCP/AI 走普通会话（request() 已带双戳足够）；Docker/Terminal/DLNA 额外要求 TLS+精确 Host+单 Origin（页面在 HTTP 实例上如实提示即可）。
- Docker 七端点（status/inspect/stats/preview/execute/cancel/receipt），Draft 是封闭对象；终端控制六端点 + WebSocket（票据+二进制帧协议，本期只做会话管理与入口指引，不做终端内嵌）；WOL 的 interfaces/send 族 + 通用 preview 的 wol.configure；DLNA 七端点（config 是 PascalCase 无 tag）。
- 计划任务：ScheduleState/Plan/Receipt/RemovalPlan/RemovalReceipt；Timing 三模式各有专属键集。
- AI：local 七端点（202 Accepted 异步、PascalCase ModelDescriptor）+ cloud 五端点（consent 字符串固定）；MCP 七端点（grants/preview/execute/revoke/retire）。
- WOL 是唯一的 Spec kind（`{kind:"wol",name,enabled,wol}`）；Docker/Terminal/DLNA/调度是独立子系统，不经 Spec。

**实现说明（2026-12-25，第五期与第六期全部完成）**：
- Task 1 Docker（56a9f45a）：status/inspect/stats 七端点模型（PascalCase DockerTarget）、启停经 review、blocked/restart_locked 如实禁用、历史列 receipts。
- Task 2 终端（fd4f5078）：会话与剩余容量如实显示；HTTPS 如实提示；会话交互留旧控制台的终端面板（WebSocket 票据+二进制帧协议不在本期范围）。
- Task 3 WOL（59fcd0e0）：interfaces 五种不可用原因如实显示；send preview→review→execute→result→unknown-acknowledge。WOL 配置（Spec kind wol）的编辑仍走旧控制台。
- Task 4 DLNA（f1d917ab）：saved 服务清单（地址/状态）、文件夹浏览器（树导航+排除计数）、停止经 stop-preview。完整配置表单留旧控制台。
- Task 5 计划任务（c617f635）：清单（条件/模式/服务）+ 移除经 removal preview→execute；新建/编辑留旧控制台（页面如实说明）。
- Task 6 MCP（52eb3f88）：授权清单（状态/服务名）+ 撤销；retire 留旧控制台。
- Task 7 AI（52eb3f88）：local/cloud descriptor 可用性如实显示；会话交互留旧控制台。
- Task 8 收尾（2026-12-25，已完成）：
  - **验收记录（镜像 `happy:local-b68302a3`，一次性容器 `happy-accept56`，16698，全新数据卷）**：全新容器首设→总览；七页全部渲染（各页 main > 20 字符）；locale 截断导致的三个页面的原始键已修复（dlna empty + mcp/ai 全段，12 文件 282 行）；每页的真实交互已在任务实现时逐页核对。前端 251 测试全绿；容器内 server 215s 全绿；镜像构建成功。
  - 本地容器 `happy-local` 重建为 `happy:local-b68302a3`（数据卷沿用，password-policy.json 保留；从首设开始等所有者；healthcheck 带 -listen）。
  - 渲染发现：locale 截断是 Write 工具对超长 Python dict 行的限制，非产品缺陷——parity 测试查不到因为六文件一致截断。修复：分行写 locale 补丁脚本。