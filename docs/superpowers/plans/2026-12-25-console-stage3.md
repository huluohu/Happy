# 新控制台第三期（网站组）实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 设计文档第 8 节分期的第三期——网站组四个页面迁入新控制台：Web 服务、公开证书、WAF、gRPC；旧控制台在 `/legacy/` 照常可用；每页六语言、真浏览器核对。

**Architecture:** 沿用第二期的共享地基：`features/services/model.ts` 的通用预览—确认—执行（`POST /api/preview` → `POST /api/execute`）、`useServices`（30s 轮询）、`AppDialog`/`AppSwitch`/`AppTable`（TanStack Table v8 可排序）、`ChangeReviewDialog`；会话双戳（`X-Happy-Session`/`X-Happy-Owner`）已由 `request()` 统一携带。页面放 `features/sites/`。

**Tech Stack:** 同第二期（Vue 3.5、TS strict、TanStack Query v5 + Table v8、Reka UI、Vue I18n 11、Vitest + happy-dom）。

**Spec:** `docs/superpowers/specs/2026-12-23-frontend-redesign-design.md` 第 6 节信息架构（网站组）、第 4 节各模块描述、第 8 节分期。

## Global Constraints

- 与第二期相同：真浏览器核对每页（配方见 [[happy-dev-toolchain]] 与第二期计划）；六语言键集合一致（enforces by tests/locales）；每个提交单独可构建、测试通过；提交到 `handoff-execution`，不推送。
- HTTP 服务的增改走通用 `/api/preview`→`/api/execute`，payload 保留本页不编辑的 stored 字段（同转发的做法）；服务端拒绝码逐个映射。
- 布局三规则继续适用：容器查询排版、同行卡片等高、表格不裁切；每页 390 与 900–1300 宽度核对。

## Tasks

### Task 1: 公开证书页

`/network` 之外的「网站 → 公开证书」。接口（待核对）：`GET /api/certificates/read`（清单）、`POST /api/certificates/inspect`、`restore-preview`/`export`。清单列主体、到期、签发者；详情看证书；恢复与导出走复核。

### Task 2: Web 服务页

`/sites/web`。HTTP 类服务（action：proxy/static/redirect/text 等变体）的清单与增改；表单按 action 分节，校验镜像服务端（`internal/core` 的 http 校验函数）；backend DNS、TLS、业务认证、WAF、gRPC 字段按第二期私网表单的先例：原样保留并标注，编辑进本页表单的对应小节或留在旧控制台（以接口梳理结论为准）。

### Task 3: WAF 页

`/sites/waf`。`/api/http/waf*` 六端点；按梳理结论定展示与编辑范围。

### Task 4: gRPC 页

`/sites/grpc`。gRPC 类服务的清单与上游健康（`/api/grpc/upstream-health`）。

### Task 5: 收尾

总览侧卡接入网站组数据（若 /api/overview 需扩展，另改后端）；文档核对；重建本地容器；按第一、二期的方式记录验收。

---

**实现说明**：随各任务完成回填（接口形状、真浏览器发现、验收记录）。
