# Docker Deployment Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL superpowers:executing-plans inline, TDD and one final independent review.

**Goal:** Deliver actual Compose/Dockerfile plus full source context for Docker-first current Happy preview.
**Architecture:** explicit same-port container bind with existing Host/Origin guard, safe readiness/probe, multi-stage nonroot private-volume image. Existing initialization; no remote recovery.
**Tech Stack:** Go1.27.3, Node24LTS build-only, Docker/Compose, Debianbookworm-slim official digest-pinned images.
**Spec:** docs/superpowers/specs/2026-10-30-docker-deployment-design.md

## Global Constraints
Native default127.0.0.1, explicit containerbind0.0.0.0 same high port; host publish127 only. UID/GID10001, data0700/files0600, readonly rootfs/no-new-privileges/cap-drop/no docker.sock/hostnetwork/privileged. No real credential/OS service change/public deployment/push. Other platforms and27modules stay in scope.

## Review Focus
- Container binding cannot silently weaken native Host/Origin/defaults or alter lifecycle flags.
- Health readiness reflects fenced/closed gateway, discloses no account/nonce and generates no state.
- Private volume ownership works on fresh named volumes and persists across recreate.
- User initialization carries no secret argv/env/log/image and keeps terminal approval/recovery denial.
- Context/archive/build excludes private state/secrets and distinguishes architecture build/run evidence.

### Task 1: usable Docker deployment slice
**Files:** cmd/happy/{container,healthcheck}.go, main.go/tests; internal/server/health.go/tests; Dockerfile/.dockerignore/docker-compose.yml; docs/docker.md/evidence/docker; scripts/check-docker-deployment.py; workflow and overall/ci docs.
**Interfaces:** managementBindAddress(listen,override string)(string,error); checkManagementHealth(address string)error; GET/health/ready; flags-container-bind/-healthcheck. Compose service happy/data volume.
- [x] RED bind/probe/readiness tests, minimal implementation GREEN with native race.
- [x] Dockerfile/Compose/context and user initialization/persistence/upgrade/rollback docs; actual native container tests and architecture builds (distinguish execution).
- [x] Independent review/fixes, full relevant gates and local Docker CI equivalent, preserve other platform matrix.
- [x] Package verified source context+standalone compose, Library deliverables/IDs; clean small commits and truthful limitations.
