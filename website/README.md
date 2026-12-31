# RADIONOISE 文档站

用 Next.js 16、Fumadocs 17、Tailwind CSS v4 与 HeroUI v3 搭建的文档站。正文在仓库根目录的 `docs/`；构建前由 `scripts/sync-docs.mjs` 复制到 `content/docs/`，这份副本不提交。

## 本地运行

```sh
cd website
pnpm install
pnpm dev
```

默认地址是 `http://localhost:3000`。生产构建：

```sh
pnpm build
pnpm start
```

## 目录

- `app/(home)/`：首页，使用 HeroUI 的 Card 与按钮样式。
- `app/docs/`：Fumadocs 文档布局与页面。
- `components/game-icons.tsx`：页面用到的游戏图标，内联成组件。
- `lib/source.ts`：内容源配置，读取 `content/docs`。
- `docs/`（仓库根目录）：公开文档正文。

## 图标

图标来自 [Nieobie/game-icon-pack](https://github.com/Nieobie/game-icon-pack)，CC0-1.0。页面只内联了用到的几个。
