---
choro: v1
slug: website-lib
title: lib
parents:
  - website
sourceFiles:
  - website/lib/cn.ts
  - website/lib/layout.shared.tsx
  - website/lib/shared.ts
  - website/lib/source.ts
gitBaseline: 9ba5054d580cfcd39179edb6402f941038426509
templateVersion: 1
language: zh
status: skeleton
generatedAt: 2026-12-31T05:50:26.880Z
---

# lib

> 确定性骨架（T0，零模型）：由文件树与 import 图生成。CHORO:HUMAN 标记对（START/END 两个 HTML 注释）包住的内容在重生成时逐字节保留；标记对之外的手改不保留（想保住一段就把它挪进标记对里）。

## 文件清单（4 个）

| 文件 | 行数 |
| --- | ---: |
| website/lib/cn.ts | 1 |
| website/lib/layout.shared.tsx | 11 |
| website/lib/shared.ts | 8 |
| website/lib/source.ts | 25 |

## 入口

- 无（没有 index/main 命名的文件，也不是包入口）

## 内部依赖

- 无内部依赖边（孤立模块）

## 外部依赖

- `cn` ×1
- `fumadocs-core` ×1
- `fumadocs-mdx` ×1
- `fumadocs-ui` ×1

## 生成说明

- 模块划分：目录初稿 + 兄弟组内聚合并（内部边 ≥3），超上限逐级下切；本组 4 个文件。
