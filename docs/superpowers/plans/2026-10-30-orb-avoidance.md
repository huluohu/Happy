# Orb Avoidance Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans inline; fresh independent behavior/code review and actual browser verification.

**Goal:** Default, restored and responsive orb never intercepts critical controls.
**Architecture:** Pure bounded edge interval solver + canonical Vue lifecycle adapter, integrated into existing App orb. No-safe-space normal-flow dock, preserved preference intent and existing keyboard/hide/task behavior.
**Tech Stack:** Vue3/TypeScript/DOM observers; no new dependency.
**Spec:** docs/superpowers/specs/2026-10-30-orb-avoidance-design.md

## Global Constraints
56px orb,24px edge inset,8px gaps; no real identity/network/system operations or stable/account merges. Saved coordinates are intent, not immediate style. Same single orb/panel owner; no repeated per-screen implementation. Preserve four themes/six languages.

## Review Focus
- Default/restored unsafe coordinates cannot render over controls before initial measurement.
- Dynamic scrolling/menu/locale/theme/viewport changes remeasure without feedback loops.
- Fully occupied edges dock accessibly instead of hiding/covering; no focus theft.
- Keyboard navigation cannot become stuck on wrong side of an occupied gap; drag release snaps safely.
- Disabled controls, internal scrollbars, overlay panels and teardown/hide/reopen are respected.

### Task 1: shared avoidance and integration
**Files:** create web/src/orb-layout.ts, web/src/use-orb-avoidance.ts, web/tests/orb-layout.test.ts; modify App.vue orb owner and style.css dock variant; DESIGN/UX and evidence.
**Interfaces:** resolveOrbPlacement(intent,viewport,obstacles,direction?) returns mode(float/docked),edge,x,y; useOrbAvoidance(preference,enabled,layoutKey,orbRef) returns reactive placement/requestLayout. Pure geometry has no DOM or persistence.
- [x] RED solver safety/default/restore/narrow/direction/dock/finite boundaries.
- [x] Implement bounded interval solver + lifecycle adapter; integrate canonical App drag/keyboard/render/hide/resize and dock; GREEN frontend gate.
- [x] Independent review, actual browser persistedunsafe/default/responsive/allthemes-locales/control-hit/fallback/enable/panel behavior; fix failures RED→GREEN.
- [x] Update design/evidence, final quality gates and screenshots; guarded Libraryv1 receipts, stable branch boundaries, clean commit.
