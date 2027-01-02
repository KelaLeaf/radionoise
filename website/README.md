# RADIONOISE 文档站

用 Next.js 16、Fumadocs 17、Tailwind CSS v4 与 HeroUI v3 搭建的文档站。正文在仓库根目录的 `docs/`；构建前由 `scripts/sync-docs.mjs` 复制到 `content/docs/`，这份副本不提交。

## 本地运行

```sh
cd website
pnpm install
pnpm dev
```

默认地址是 `http://localhost:3000`。生产构建输出到 `out/`，可以放在任意静态托管上：

```sh
pnpm build
```

`pnpm build` 依次同步正文、执行 Next.js 静态导出、把 `out/llms.mdx/` 下的 Markdown 复制到页面路径，`/docs/...md` 与 `/docs.md` 链接指向复制后的文件。搜索在浏览器里计算，索引文件是 `out/api/search`。本地预览静态产物可以用 `npx serve out`。

## 目录

- `app/(home)/`：首页，使用 HeroUI 的 Card 与按钮样式。
- `app/docs/`：Fumadocs 文档布局与页面。
- `components/search.tsx`、`components/provider.tsx`：静态搜索对话框与根 Provider。
- `components/game-icons.tsx`：页面用到的游戏图标，内联成组件。
- `lib/source.ts`：内容源配置，读取 `content/docs`。
- `docs/`（仓库根目录）：公开文档正文。

## 图标

图标来自 [Nieobie/game-icon-pack](https://github.com/Nieobie/game-icon-pack)，CC0-1.0。页面用到的图标列在 `scripts/fetch-icons.mjs` 里，脚本把它们写进 `components/game-icons-data.ts`；`components/game-icons.tsx` 的 `GameIcon` 读取这份数据。增加图标时改脚本里的列表再重跑：

```sh
node scripts/fetch-icons.mjs
GAME_ICON_PACK_DIR=/path/to/game-icon-pack node scripts/fetch-icons.mjs
```

不带参数时从 GitHub 取 `main` 分支的 `no-padding` 变体；有本地克隆时用 `--pack` 或环境变量指定目录，脚本按 `svg/no-padding/<分类>/<名字>.svg` 查找。
