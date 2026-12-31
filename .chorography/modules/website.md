---
choro: v1
slug: website
title: website
parents: []
sourceFiles:
  - website/README.md
  - website/next-env.d.ts
  - website/next.config.mjs
  - website/package.json
  - website/postcss.config.mjs
  - website/proxy.ts
  - website/tsconfig.json
gitBaseline: 9ba5054d580cfcd39179edb6402f941038426509
templateVersion: 1
language: zh
status: skeleton
generatedAt: 2026-12-31T05:50:26.880Z
---

# website

> 确定性骨架（T0，零模型）：由文件树与 import 图生成。CHORO:HUMAN 标记对（START/END 两个 HTML 注释）包住的内容在重生成时逐字节保留；标记对之外的手改不保留（想保住一段就把它挪进标记对里）。

## 文件清单（7 个）

| 文件 | 行数 |
| --- | ---: |
| website/README.md | 30 |
| website/next-env.d.ts | 7 |
| website/next.config.mjs | 23 |
| website/package.json | 36 |
| website/postcss.config.mjs | 7 |
| website/proxy.ts | 24 |
| website/tsconfig.json | 34 |

## 入口

- 无（没有 index/main 命名的文件，也不是包入口）

## 内部依赖

- 无内部依赖边（孤立模块）

## 外部依赖

- `@/lib` ×1
- `fumadocs-core` ×1
- `fumadocs-mdx` ×1
- `next` ×2

## 生成说明

- 模块划分：目录初稿 + 兄弟组内聚合并（内部边 ≥3），超上限逐级下切；本组 7 个文件。
- 2 条相对引用没有解析到仓库内文件（别名/动态路径），未计入依赖图。
