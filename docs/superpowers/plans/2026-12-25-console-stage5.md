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

`/devices/docker`。容器清单与操作，以接口梳理结论为准。

### Task 2: Web 终端页

`/devices/terminal`。终端会话的启动与承载方式以梳理结论为准（可能只是入口指引而非页面内嵌）。

### Task 3: WOL 页

`/devices/wol`。接口列表、发送预览→执行→结果。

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

**实现说明**：随各任务完成回填。
