---
choro: v1
slug: website-app
title: app
parents:
  - website
sourceFiles:
  - website/app/(home)/layout.tsx
  - website/app/(home)/page.tsx
  - website/app/api/search/route.ts
  - website/app/docs/[[...slug]]/page.tsx
  - website/app/docs/layout.tsx
  - website/app/global.css
  - website/app/layout.tsx
  - website/app/llms-full.txt/route.ts
  - website/app/llms.mdx/[...path]/route.ts
  - website/app/llms.txt/route.ts
gitBaseline: 9ba5054d580cfcd39179edb6402f941038426509
templateVersion: 1
language: zh
status: skeleton
generatedAt: 2026-12-31T05:50:26.880Z
---

# app

> 确定性骨架（T0，零模型）：由文件树与 import 图生成。CHORO:HUMAN 标记对（START/END 两个 HTML 注释）包住的内容在重生成时逐字节保留；标记对之外的手改不保留（想保住一段就把它挪进标记对里）。

## 文件清单（10 个）

| 文件 | 行数 |
| --- | ---: |
| website/app/(home)/layout.tsx | 6 |
| website/app/(home)/page.tsx | 80 |
| website/app/api/search/route.ts | 4 |
| website/app/docs/[[...slug]]/page.tsx | 60 |
| website/app/docs/layout.tsx | 11 |
| website/app/global.css | 17 |
| website/app/layout.tsx | 19 |
| website/app/llms-full.txt/route.ts | 7 |
| website/app/llms.mdx/[...path]/route.ts | 20 |
| website/app/llms.txt/route.ts | 7 |

## 入口

- 无（没有 index/main 命名的文件，也不是包入口）

## 内部依赖

- 无内部依赖边（孤立模块）

## 外部依赖

- `@/components` ×2
- `@/lib` ×8
- `@heroui/react` ×1
- `fumadocs-core` ×1
- `fumadocs-ui` ×4
- `next` ×3

## 生成说明

- 模块划分：目录初稿 + 兄弟组内聚合并（内部边 ≥3），超上限逐级下切；本组 10 个文件。
