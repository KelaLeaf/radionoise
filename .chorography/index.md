---
choro: v1
repo: radionoise
gitBaseline: 9ba5054d580cfcd39179edb6402f941038426509
templateVersion: 1
generatedAt: 2026-12-31T05:50:26.880Z
language: zh
---

# radionoise · 仓库地志

T0 确定性骨架（零模型）。页面在 `modules/` 下，真源是本目录的 Markdown；本文件整页机器所有、可随时重算（spec §4）。

- 扫描 42 个文件，划出 15 个模块。
- 2 条相对引用未解析（别名/动态路径），未计入依赖图。

## 模块目录

| 模块 | 页面 | 文件数 | 内部边 | 外部依赖 |
| --- | --- | ---: | ---: | ---: |
| radionoise（仓库根） | [root](modules/root.md) | 3 | 0 | 0 |
| demo-pack | [assets-demo-pack](modules/assets-demo-pack.md) | 2 | 0 | 0 |
| docs | [docs](modules/docs.md) | 1 | 0 | 0 |
| developers | [docs-developers](modules/docs-developers.md) | 1 | 0 | 0 |
| guides | [docs-guides](modules/docs-guides.md) | 1 | 0 | 0 |
| mod | [mod](modules/mod.md) | 1 | 0 | 0 |
| run | [mod-run](modules/mod-run.md) | 3 | 0 | 0 |
| src | [mod-src](modules/mod-src.md) | 2 | 0 | 0 |
| target | [target](modules/target.md) | 1 | 0 | 0 |
| website | [website](modules/website.md) | 7 | 0 | 4 |
| app | [website-app](modules/website-app.md) | 10 | 1 | 6 |
| components | [website-components](modules/website-components.md) | 2 | 0 | 2 |
| content | [website-content](modules/website-content.md) | 3 | 0 | 0 |
| lib | [website-lib](modules/website-lib.md) | 4 | 2 | 4 |
| scripts | [website-scripts](modules/website-scripts.md) | 1 | 0 | 0 |

## 脚本命令（根 package.json）

- 无 scripts 字段或没有根 package.json。
