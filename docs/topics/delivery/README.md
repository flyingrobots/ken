---
title: "Delivery Planning"
summary: "Overview and index of KEN's gate dependency DAG, build plan, and portable proposed task graph."
type: reference
created: 2026-12-29T02:27:00-08:00
visibility: public
authors:
  - James Ross
  - Antigravity
---

# Delivery planning

This topic collects KEN's build order, acceptance gate DAG, and portable proposed task graph. None of the documents here claims implementation status on its own.

## Documents

Use Table 1 to locate the build order and machine-readable proposed task graph.

| Page | Type | Purpose |
| --- | --- | --- |
| [build-plan.md](build-plan.md) | Reference | Gate DAG, workstream deliverables, acceptance gates, and release policy |
| [tasks.json](../../tasks.json) | Data | Portable proposed task DAG, not a Taskalisk import schema |

_Table 1. Delivery topic documents. Return to the [engineering canon index](../../README.md) for the full reading order._

Acceptance dependencies govern unlock order; speculative work may proceed in isolation without claiming an early unlock.

## Colophon

This index page is agent-written (Antigravity, 2026-12-29) and is **human review pending**.
